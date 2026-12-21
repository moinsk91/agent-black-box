from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime

from fastapi import Request

from packages.internal_auth import (
    DEVELOPMENT_INTERNAL_SERVICE_TOKEN,
    INTERNAL_SERVICE_IDENTITY_HEADER,
    INTERNAL_SERVICE_TOKEN_HEADER,
)
from packages.runtime_security import is_production, require_production_secret

OPERATOR_TOKEN_HEADER = "X-ABBX-Operator-Token"
OPERATOR_READ_TOKEN_ENV = "ABB_OPERATOR_READ_TOKEN"
OPERATOR_SCOPED_TOKENS_ENV = "ABB_OPERATOR_SCOPED_TOKENS_JSON"
DEVELOPMENT_OPERATOR_READ_TOKEN = "operator_dev_readonly"

ALL_OPERATOR_READ_SCOPES: frozenset[str] = frozenset(
    {
        "operator:read",
        "capabilities:read",
        "health:read",
        "runs:read",
        "agents:read",
        "events:read",
        "detections:read",
        "incidents:read",
        "graphs:read",
        "swarm:read",
        "provenance:read",
        "defense:read",
        "approvals:read",
        "containment:read",
    }
)

_FORBIDDEN_INTERNAL_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        DEVELOPMENT_INTERNAL_SERVICE_TOKEN,
        "collector_dev",
        "demo_reset_dev",
        "agentbb_dev",
    }
)


class OperatorAPIError(Exception):
    """Structured error raised by /operator/v1 endpoints."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: dict[str, object] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details or {}


@dataclass(frozen=True)
class OperatorPrincipal:
    principal_type: str
    scopes: frozenset[str]

    def has_scope(self, required_scope: str) -> bool:
        return "operator:read" in self.scopes or required_scope in self.scopes


def _collect_forbidden_service_secrets() -> tuple[str, ...]:
    forbidden: list[str] = []
    for key, value in os.environ.items():
        if (
            key.startswith("ABB_INTERNAL_SERVICE_TOKEN")
            or key in {
                "ABB_COLLECTOR_SHARED_TOKEN",
                "COLLECTOR_SHARED_TOKEN",
                "DEMO_RESET_TOKEN",
                "ABB_DEFENSE_ADMIN_TOKEN",
            }
        ):
            cleaned = value.strip()
            if cleaned:
                forbidden.append(cleaned)
    return tuple(forbidden)


def _is_privileged_internal_credential(candidate: str) -> bool:
    lowered = candidate.strip().lower()
    if lowered in _FORBIDDEN_INTERNAL_PLACEHOLDERS or lowered.startswith("service_dev_"):
        return True
    for internal_secret in _collect_forbidden_service_secrets():
        if hmac.compare_digest(candidate.encode("utf-8"), internal_secret.encode("utf-8")):
            return True
    return False


def _load_configured_operator_tokens() -> list[tuple[str, frozenset[str]]]:
    entries: list[tuple[str, frozenset[str]]] = []

    raw_primary = os.getenv(OPERATOR_READ_TOKEN_ENV)
    if raw_primary is None:
        if is_production():
            raise OperatorAPIError(
                status_code=503,
                code="operator_auth_not_configured",
                message="ABB_OPERATOR_READ_TOKEN must be configured in production.",
            )
        primary_token = DEVELOPMENT_OPERATOR_READ_TOKEN
    else:
        primary_candidate = raw_primary.strip()
        if not primary_candidate:
            raise OperatorAPIError(
                status_code=503,
                code="operator_auth_not_configured",
                message="ABB_OPERATOR_READ_TOKEN must not be empty.",
            )
        try:
            primary_token = require_production_secret(
                OPERATOR_READ_TOKEN_ENV,
                primary_candidate,
            )
        except RuntimeError as exc:
            raise OperatorAPIError(
                status_code=503,
                code="operator_auth_not_configured",
                message=str(exc),
            ) from exc

    if _is_privileged_internal_credential(primary_token):
        raise OperatorAPIError(
            status_code=503,
            code="operator_auth_misconfigured",
            message="ABB_OPERATOR_READ_TOKEN must be distinct from internal service tokens.",
        )
    entries.append((primary_token, frozenset({"operator:read"})))

    raw_scoped = os.getenv(OPERATOR_SCOPED_TOKENS_ENV, "").strip()
    if raw_scoped:
        try:
            parsed = json.loads(raw_scoped)
        except ValueError as exc:
            raise OperatorAPIError(
                status_code=503,
                code="operator_auth_misconfigured",
                message="ABB_OPERATOR_SCOPED_TOKENS_JSON is not valid JSON.",
            ) from exc
        if not isinstance(parsed, dict):
            raise OperatorAPIError(
                status_code=503,
                code="operator_auth_misconfigured",
                message="ABB_OPERATOR_SCOPED_TOKENS_JSON must be a JSON object mapping token -> scope list.",
            )
        for token_key, raw_scopes in parsed.items():
            if not isinstance(token_key, str) or not token_key.strip():
                raise OperatorAPIError(
                    status_code=503,
                    code="operator_auth_misconfigured",
                    message="Scoped operator token keys must be non-empty strings.",
                )
            cleaned_key = token_key.strip()
            try:
                validated_key = require_production_secret(
                    OPERATOR_SCOPED_TOKENS_ENV,
                    cleaned_key,
                )
            except RuntimeError as exc:
                raise OperatorAPIError(
                    status_code=503,
                    code="operator_auth_misconfigured",
                    message=str(exc),
                ) from exc
            if _is_privileged_internal_credential(validated_key):
                raise OperatorAPIError(
                    status_code=503,
                    code="operator_auth_misconfigured",
                    message="Scoped operator tokens must not reuse internal service credentials.",
                )
            if not isinstance(raw_scopes, list) or not raw_scopes:
                raise OperatorAPIError(
                    status_code=503,
                    code="operator_auth_misconfigured",
                    message="Each scoped operator token must declare a non-empty list of read-only scopes.",
                )
            scope_set: set[str] = set()
            for item in raw_scopes:
                if not isinstance(item, str) or item not in ALL_OPERATOR_READ_SCOPES:
                    raise OperatorAPIError(
                        status_code=503,
                        code="operator_auth_misconfigured",
                        message=f"Unsupported or non-read-only operator scope configured: {item!r}",
                    )
                scope_set.add(item)
            entries.append((validated_key, frozenset(scope_set)))

    return entries


def _extract_operator_token(request: Request) -> str:
    if (
        request.headers.get(INTERNAL_SERVICE_TOKEN_HEADER)
        or request.headers.get(INTERNAL_SERVICE_IDENTITY_HEADER)
    ):
        raise OperatorAPIError(
            status_code=403,
            code="operator_privilege_boundary_violation",
            message=(
                "Internal service transport headers are forbidden on /operator/v1. "
                "Use a dedicated least-privilege operator read token."
            ),
        )

    header_token = request.headers.get(OPERATOR_TOKEN_HEADER)
    auth_header = request.headers.get("Authorization")

    bearer_token: str | None = None
    if auth_header:
        scheme, _, remainder = auth_header.strip().partition(" ")
        if scheme.lower() != "bearer" or not remainder.strip():
            raise OperatorAPIError(
                status_code=401,
                code="invalid_authorization_header",
                message="Authorization header must use Bearer <token> format.",
            )
        bearer_token = remainder.strip()

    if header_token and header_token.strip():
        candidate = header_token.strip()
    elif bearer_token:
        candidate = bearer_token
    else:
        raise OperatorAPIError(
            status_code=401,
            code="operator_authentication_required",
            message=(
                "Operator authentication required. Supply X-ABBX-Operator-Token "
                "or Authorization: Bearer <token>."
            ),
        )

    if _is_privileged_internal_credential(candidate):
        raise OperatorAPIError(
            status_code=403,
            code="operator_privilege_boundary_violation",
            message=(
                "Internal service or collector credentials cannot be used as operator tokens."
            ),
        )
    return candidate


def require_operator_scope(required_scope: str):
    if required_scope not in ALL_OPERATOR_READ_SCOPES:
        raise ValueError(f"Unknown operator read scope: {required_scope}")

    def _dependency(request: Request) -> OperatorPrincipal:
        configured = _load_configured_operator_tokens()
        provided = _extract_operator_token(request)

        matched_scopes: frozenset[str] | None = None
        for expected_token, scopes in configured:
            if hmac.compare_digest(
                provided.encode("utf-8"),
                expected_token.encode("utf-8"),
            ):
                matched_scopes = scopes
                break

        if matched_scopes is None:
            raise OperatorAPIError(
                status_code=401,
                code="invalid_operator_token",
                message="Invalid operator read token.",
            )

        principal = OperatorPrincipal(
            principal_type="operator_readonly",
            scopes=matched_scopes,
        )
        if not principal.has_scope(required_scope):
            raise OperatorAPIError(
                status_code=403,
                code="insufficient_operator_scope",
                message=f"Operator token lacks required read-only scope '{required_scope}'.",
                details={"required_scope": required_scope},
            )
        return principal

    return _dependency


def _cursor_signing_key() -> bytes:
    seed = os.getenv(OPERATOR_READ_TOKEN_ENV, DEVELOPMENT_OPERATOR_READ_TOKEN).strip()
    return hashlib.sha256(f"abbx-operator-v1-cursor:{seed}".encode("utf-8")).digest()


def encode_operator_cursor(timestamp_iso: str, record_id: str) -> str:
    payload = json.dumps(
        {"ts": timestamp_iso, "id": record_id},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    sig = hmac.new(_cursor_signing_key(), payload, hashlib.sha256).hexdigest()[:24]
    envelope = json.dumps(
        {"p": base64.urlsafe_b64encode(payload).decode("ascii"), "s": sig},
        separators=(",", ":"),
    ).encode("utf-8")
    return base64.urlsafe_b64encode(envelope).decode("ascii").rstrip("=")


def decode_operator_cursor(cursor: str) -> tuple[datetime, str]:
    cleaned = cursor.strip()
    if not cleaned or len(cleaned) > 512:
        raise OperatorAPIError(
            status_code=400,
            code="invalid_cursor",
            message="Pagination cursor is empty or exceeds maximum length.",
        )
    padding = "=" * (-len(cleaned) % 4)
    try:
        raw_envelope = base64.urlsafe_b64decode((cleaned + padding).encode("ascii"))
        envelope = json.loads(raw_envelope.decode("utf-8"))
        encoded_payload = envelope["p"]
        provided_sig = envelope["s"]
        if not isinstance(encoded_payload, str) or not isinstance(provided_sig, str):
            raise ValueError("invalid cursor fields")
        payload_bytes = base64.urlsafe_b64decode(encoded_payload.encode("ascii"))
    except Exception as exc:
        raise OperatorAPIError(
            status_code=400,
            code="invalid_cursor",
            message="Malformed pagination cursor.",
        ) from exc

    expected_sig = hmac.new(_cursor_signing_key(), payload_bytes, hashlib.sha256).hexdigest()[:24]
    if not hmac.compare_digest(provided_sig.encode("ascii"), expected_sig.encode("ascii")):
        raise OperatorAPIError(
            status_code=400,
            code="invalid_cursor",
            message="Pagination cursor integrity check failed.",
        )

    try:
        parsed = json.loads(payload_bytes.decode("utf-8"))
        ts_raw = parsed["ts"]
        record_id = parsed["id"]
        if not isinstance(ts_raw, str) or not isinstance(record_id, str) or not record_id:
            raise ValueError("missing cursor values")
        normalized_ts = ts_raw[:-1] + "+00:00" if ts_raw.endswith("Z") else ts_raw
        dt = datetime.fromisoformat(normalized_ts)
        if dt.tzinfo is None:
            raise ValueError("cursor timestamp must include timezone")
    except Exception as exc:
        raise OperatorAPIError(
            status_code=400,
            code="invalid_cursor",
            message="Pagination cursor payload is invalid.",
        ) from exc

    return dt, record_id
