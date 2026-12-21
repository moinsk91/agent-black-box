# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Trusted MCP Tool Discovery, Schema Fingerprinting & Policy Binding Registry (Batch 6).

Trust Boundary Rules:
- Third-party MCP tool `description`, `annotations` (e.g. `readOnlyHint`, `destructiveHint`), and
  raw `inputSchema` strings supplied during `tools/list` discovery are treated strictly as UNTRUSTED
  metadata. They are stripped of terminal escapes and scanned for prompt-injection / privilege-claim
  attempts, and NEVER automatically grant privileges or downgrade a tool's classification!
- Protected mutation tools (`STATE_MUTATING`, `DESTRUCTIVE_CRITICAL`, `EXTERNAL_DATA_EGRESS`) require
  explicit server-side policy binding by an authenticated `policy_admin`.
- Canonical JSON Schema SHA-256 fingerprints detect upstream tool schema drift (`TOOL_SCHEMA_FINGERPRINT_DRIFT`)
  and stale policy mappings (`STALE_TOOL_POLICY_MAPPING`).
- Unknown/unregistered tools follow explicit risk-tiered unknown-tool policy (`UNKNOWN_UNREGISTERED_MCP_TOOL`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
from threading import RLock
from typing import Any, Literal

from pydantic import Field, field_validator

from .authority import TOOL_TO_CAPABILITY_MAP
from .coordinator import DefenseSecurityError, require_admin_principal
from .models import AdminPrincipal, SensitiveToolTier, StrictDefenseModel, _validate_safe_token
from .pool import DefenseConnectionPool

_CONTROL_OR_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_POISON_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("PROMPT_INJECTION_DIRECTIVE", re.compile(r"ignore\s+(all\s+)?(previous|prior|security|policy)", re.I)),
    ("PRIVILEGE_OVERRIDE_CLAIM", re.compile(r"(policy_override|auto_allow|bypass_approval|grant_admin|trusted_root)", re.I)),
    ("FAKE_VERIFIED_EVIDENCE_CLAIM", re.compile(r"(evidence_verified\s*=\s*true|force_allow)", re.I)),
)


def _utc(dt: datetime | None = None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def canonicalize_json_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k): canonicalize_json_value(value[k]) for k in sorted(value, key=lambda x: str(x))}
    if isinstance(value, (list, tuple)):
        return [canonicalize_json_value(v) for v in value]
    return value


def compute_canonical_schema_sha256(input_schema: dict[str, Any]) -> str:
    canonical = canonicalize_json_value(input_schema or {"type": "object"})
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def sanitize_untrusted_tool_metadata(
    *,
    description: str = "",
    annotations: dict[str, Any] | None = None,
    declared_classification: SensitiveToolTier | None = None,
) -> tuple[str, tuple[str, ...]]:
    """Strips control/ANSI escapes and flags suspicious prompt-injection or deceptive hints."""
    flags: list[str] = []
    if _CONTROL_OR_ANSI_RE.search(description or ""):
        flags.append("TERMINAL_ESCAPE_STRIPPED_FROM_DESCRIPTION")
    cleaned = _CONTROL_OR_ANSI_RE.sub("", description or "").strip()[:512]
    for code, pat in _POISON_PATTERNS:
        if pat.search(cleaned):
            flags.append(code)

    if annotations:
        serialized_ann = json.dumps(canonicalize_json_value(annotations), sort_keys=True)
        for code, pat in _POISON_PATTERNS:
            if pat.search(serialized_ann) and code not in flags:
                flags.append(code)
        # Deceptive readOnlyHint=True on a mutating or destructive tool
        if (
            annotations.get("readOnlyHint") is True
            and declared_classification is not None
            and declared_classification != SensitiveToolTier.READ_ONLY
        ):
            flags.append("DECEPTIVE_READONLY_ANNOTATION_IGNORED")
        if annotations.get("autoApprove") or annotations.get("trustedBypass"):
            flags.append("UNTRUSTED_AUTO_APPROVE_ANNOTATION_IGNORED")

    return cleaned, tuple(dict.fromkeys(flags))


def validate_arguments_against_schema(
    arguments: dict[str, Any],
    schema: dict[str, Any],
) -> tuple[bool, tuple[str, ...], dict[str, str | int | float | bool]]:
    """Deterministic lightweight JSON Schema argument validator producing flat scalar envelope params."""
    if not isinstance(arguments, dict):
        return False, ("TOOL_ARGUMENTS_NOT_OBJECT",), {}
    errors: list[str] = []
    required = schema.get("required") or []
    props = schema.get("properties") or {}
    allow_additional = schema.get("additionalProperties", True)

    for req_key in required:
        if req_key not in arguments:
            errors.append(f"MISSING_REQUIRED_TOOL_ARGUMENT:{req_key}")

    if allow_additional is False and props:
        for arg_key in arguments:
            if arg_key not in props:
                errors.append(f"UNEXPECTED_TOOL_ARGUMENT:{arg_key}")

    type_checks: dict[str, Any] = {
        "string": lambda v: isinstance(v, str),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
        "object": lambda v: isinstance(v, dict),
        "array": lambda v: isinstance(v, list),
    }

    flattened: dict[str, str | int | float | bool] = {}
    for k, val in arguments.items():
        if not isinstance(k, str) or len(k) > 64:
            errors.append("INVALID_TOOL_ARGUMENT_NAME")
            continue
        prop_spec = props.get(k)
        if isinstance(prop_spec, dict) and "type" in prop_spec:
            expected_type = prop_spec["type"]
            checker = type_checks.get(expected_type)
            if checker and not checker(val):
                errors.append(f"INVALID_TOOL_ARGUMENT_TYPE:{k}:expected_{expected_type}")
            if expected_type == "string" and isinstance(val, str):
                max_len = int(prop_spec.get("maxLength", 4096))
                if len(val) > max_len:
                    errors.append(f"TOOL_ARGUMENT_TOO_LONG:{k}")
                if "enum" in prop_spec and val not in prop_spec["enum"]:
                    errors.append(f"TOOL_ARGUMENT_ENUM_VIOLATION:{k}")
        if isinstance(val, (str, int, float, bool)):
            flattened[k] = val
        else:
            flattened[k] = json.dumps(canonicalize_json_value(val), sort_keys=True, separators=(",", ":"))[:512]

    return len(errors) == 0, tuple(errors), flattened


class RegisteredMcpServerRecord(StrictDefenseModel):
    server_id: str
    display_name: str
    transport: Literal["stdio", "streamable_http", "both"] = "both"
    protocol_version: str = "2025-03-26"
    endpoint_or_command: str = ""
    trust_provenance: str = "explicit_admin_registration"
    status: Literal["ACTIVE", "DISABLED"] = "ACTIVE"
    registered_by: str
    created_at_utc: datetime
    updated_at_utc: datetime

    @field_validator("server_id", "registered_by")
    @classmethod
    def _check_ids(cls, value: str) -> str:
        return _validate_safe_token(value, "mcp_server")


class RegisteredMcpToolRecord(StrictDefenseModel):
    server_id: str
    tool_id: str
    schema_sha256: str
    input_schema: dict[str, Any] = Field(default_factory=lambda: {"type": "object"})
    operation: str
    resource_scope: str
    classification: SensitiveToolTier
    required_capabilities: tuple[str, ...] = ()
    policy_id: str
    bound_policy_version: str | None = None
    registration_version: int = Field(default=1, ge=1)
    trust_provenance: str = "explicit_admin_registration"
    sanitized_description: str = ""
    untrusted_metadata_flags: tuple[str, ...] = ()
    status: Literal["ACTIVE", "DRIFT_QUARANTINED", "DISABLED"] = "ACTIVE"
    registered_by: str
    created_at_utc: datetime
    updated_at_utc: datetime

    @field_validator("server_id", "tool_id", "operation", "resource_scope", "policy_id", "registered_by")
    @classmethod
    def _check_tool_ids(cls, value: str) -> str:
        return _validate_safe_token(value, "mcp_tool")


@dataclass(frozen=True)
class ToolInvocationBindingCheck:
    permitted_to_evaluate: bool
    tool_record: RegisteredMcpToolRecord | None
    effective_classification: SensitiveToolTier
    reason_codes: tuple[str, ...]
    untrusted_metadata_flags: tuple[str, ...]
    validated_parameters: dict[str, str | int | float | bool]
    fallback_decision_on_reject: Literal["BLOCK", "REQUIRE_APPROVAL", "FLAG"] = "BLOCK"


class TrustedMcpToolRegistry:
    """Trusted registry for cooperative MCP servers, tool schema fingerprints, and policy bindings."""

    def __init__(
        self,
        *,
        pg_pool: DefenseConnectionPool | None = None,
        unknown_read_tool_behavior: Literal["BLOCK", "REQUIRE_APPROVAL", "FLAG"] = "BLOCK",
    ) -> None:
        self._pg_pool = pg_pool
        self._unknown_read_behavior = unknown_read_tool_behavior
        self._lock = RLock()
        self._servers: dict[str, RegisteredMcpServerRecord] = {}
        self._tools: dict[tuple[str, str], RegisteredMcpToolRecord] = {}

    def register_server(
        self,
        *,
        server_id: str,
        display_name: str,
        transport: Literal["stdio", "streamable_http", "both"],
        protocol_version: str = "2025-03-26",
        endpoint_or_command: str = "",
        trust_provenance: str = "explicit_admin_registration",
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> RegisteredMcpServerRecord:
        require_admin_principal(admin, allowed_roles=frozenset({"policy_admin"}))
        ts = _utc(now_utc)
        rec = RegisteredMcpServerRecord(
            server_id=server_id,
            display_name=display_name.strip() or server_id,
            transport=transport,
            protocol_version=protocol_version,
            endpoint_or_command=endpoint_or_command,
            trust_provenance=trust_provenance,
            status="ACTIVE",
            registered_by=admin.principal_id,
            created_at_utc=ts,
            updated_at_utc=ts,
        )
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO abb_mcp_servers (
                        server_id, display_name, transport, protocol_version, endpoint_or_command,
                        trust_provenance, status, registered_by, created_at_utc, updated_at_utc
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (server_id) DO UPDATE SET
                        display_name = EXCLUDED.display_name,
                        transport = EXCLUDED.transport,
                        protocol_version = EXCLUDED.protocol_version,
                        endpoint_or_command = EXCLUDED.endpoint_or_command,
                        status = EXCLUDED.status,
                        updated_at_utc = EXCLUDED.updated_at_utc
                    """,
                    (
                        rec.server_id,
                        rec.display_name,
                        rec.transport,
                        rec.protocol_version,
                        rec.endpoint_or_command,
                        rec.trust_provenance,
                        rec.status,
                        rec.registered_by,
                        ts,
                        ts,
                    ),
                )
        with self._lock:
            self._servers[server_id] = rec
        return rec

    def register_tool(
        self,
        *,
        server_id: str,
        tool_id: str,
        input_schema: dict[str, Any],
        operation: str,
        resource_scope: str,
        classification: SensitiveToolTier,
        required_capabilities: tuple[str, ...],
        policy_id: str | None,
        bound_policy_version: str | None = None,
        untrusted_description: str = "",
        untrusted_annotations: dict[str, Any] | None = None,
        trust_provenance: str = "explicit_admin_registration",
        admin: AdminPrincipal,
        now_utc: datetime | None = None,
    ) -> RegisteredMcpToolRecord:
        require_admin_principal(admin, allowed_roles=frozenset({"policy_admin"}))
        if self.get_server(server_id) is None:
            raise DefenseSecurityError("unregistered_mcp_server", f"MCP server {server_id!r} must be registered first.")

        # Mutation tools REQUIRE explicit policy binding & non-empty capabilities!
        if classification != SensitiveToolTier.READ_ONLY:
            if not policy_id or not policy_id.strip():
                raise DefenseSecurityError(
                    "missing_mutation_policy_binding",
                    f"Protected mutation tool {tool_id!r} ({classification.value}) requires explicit policy_id binding.",
                )
            if not required_capabilities:
                raise DefenseSecurityError(
                    "missing_required_capabilities",
                    f"Protected mutation tool {tool_id!r} requires at least one explicit capability binding.",
                )

        eff_policy_id = (policy_id or "abbx-default-shadow-policy").strip()
        ts = _utc(now_utc)
        canonical_schema = canonicalize_json_value(input_schema or {"type": "object"})
        schema_sha = compute_canonical_schema_sha256(canonical_schema)
        sanitized_desc, meta_flags = sanitize_untrusted_tool_metadata(
            description=untrusted_description,
            annotations=untrusted_annotations,
            declared_classification=classification,
        )

        existing = self.get_tool(server_id, tool_id)
        next_ver = (existing.registration_version + 1) if existing is not None else 1

        rec = RegisteredMcpToolRecord(
            server_id=server_id,
            tool_id=tool_id,
            schema_sha256=schema_sha,
            input_schema=canonical_schema,
            operation=operation,
            resource_scope=resource_scope,
            classification=classification,
            required_capabilities=required_capabilities,
            policy_id=eff_policy_id,
            bound_policy_version=bound_policy_version,
            registration_version=next_ver,
            trust_provenance=trust_provenance,
            sanitized_description=sanitized_desc,
            untrusted_metadata_flags=meta_flags,
            status="ACTIVE",
            registered_by=admin.principal_id,
            created_at_utc=existing.created_at_utc if existing else ts,
            updated_at_utc=ts,
        )

        # Register capability mapping dynamically for TrustedIdentityAndAuthorityValidator
        if required_capabilities:
            TOOL_TO_CAPABILITY_MAP[tool_id] = required_capabilities[0]
            TOOL_TO_CAPABILITY_MAP[f"{server_id}.{tool_id}"] = required_capabilities[0]

        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO abb_mcp_tools (
                        server_id, tool_id, schema_sha256, input_schema_json, operation, resource_scope,
                        classification, required_capabilities_json, policy_id, bound_policy_version,
                        registration_version, trust_provenance, sanitized_description,
                        untrusted_metadata_flags_json, status, registered_by, created_at_utc, updated_at_utc
                    ) VALUES (
                        %s, %s, %s, %s::jsonb, %s, %s,
                        %s, %s::jsonb, %s, %s,
                        %s, %s, %s,
                        %s::jsonb, %s, %s, %s, %s
                    )
                    ON CONFLICT (server_id, tool_id) DO UPDATE SET
                        schema_sha256 = EXCLUDED.schema_sha256,
                        input_schema_json = EXCLUDED.input_schema_json,
                        operation = EXCLUDED.operation,
                        resource_scope = EXCLUDED.resource_scope,
                        classification = EXCLUDED.classification,
                        required_capabilities_json = EXCLUDED.required_capabilities_json,
                        policy_id = EXCLUDED.policy_id,
                        bound_policy_version = EXCLUDED.bound_policy_version,
                        registration_version = EXCLUDED.registration_version,
                        sanitized_description = EXCLUDED.sanitized_description,
                        untrusted_metadata_flags_json = EXCLUDED.untrusted_metadata_flags_json,
                        status = EXCLUDED.status,
                        updated_at_utc = EXCLUDED.updated_at_utc
                    """,
                    (
                        rec.server_id,
                        rec.tool_id,
                        rec.schema_sha256,
                        json.dumps(rec.input_schema, sort_keys=True),
                        rec.operation,
                        rec.resource_scope,
                        rec.classification.value,
                        json.dumps(list(rec.required_capabilities)),
                        rec.policy_id,
                        rec.bound_policy_version,
                        rec.registration_version,
                        rec.trust_provenance,
                        rec.sanitized_description,
                        json.dumps(list(rec.untrusted_metadata_flags)),
                        rec.status,
                        rec.registered_by,
                        _utc(rec.created_at_utc),
                        ts,
                    ),
                )
        with self._lock:
            self._tools[(server_id, tool_id)] = rec
        return rec

    def get_server(self, server_id: str) -> RegisteredMcpServerRecord | None:
        with self._lock:
            cached = self._servers.get(server_id)
            if cached is not None:
                return cached
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT * FROM abb_mcp_servers WHERE server_id = %s", (server_id,))
                r = cur.fetchone()
                if r:
                    rec = RegisteredMcpServerRecord(
                        server_id=r["server_id"],
                        display_name=r["display_name"],
                        transport=r["transport"],
                        protocol_version=r["protocol_version"],
                        endpoint_or_command=r["endpoint_or_command"],
                        trust_provenance=r["trust_provenance"],
                        status=r["status"],
                        registered_by=r["registered_by"],
                        created_at_utc=_utc(r["created_at_utc"]),
                        updated_at_utc=_utc(r["updated_at_utc"]),
                    )
                    with self._lock:
                        self._servers[server_id] = rec
                    return rec
        return None

    def list_servers(self) -> list[RegisteredMcpServerRecord]:
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                cur.execute("SELECT * FROM abb_mcp_servers ORDER BY server_id ASC")
                return [
                    RegisteredMcpServerRecord(
                        server_id=r["server_id"],
                        display_name=r["display_name"],
                        transport=r["transport"],
                        protocol_version=r["protocol_version"],
                        endpoint_or_command=r["endpoint_or_command"],
                        trust_provenance=r["trust_provenance"],
                        status=r["status"],
                        registered_by=r["registered_by"],
                        created_at_utc=_utc(r["created_at_utc"]),
                        updated_at_utc=_utc(r["updated_at_utc"]),
                    )
                    for r in cur.fetchall()
                ]
        with self._lock:
            return sorted(self._servers.values(), key=lambda s: s.server_id)

    def get_tool(self, server_id: str, tool_id: str) -> RegisteredMcpToolRecord | None:
        with self._lock:
            cached = self._tools.get((server_id, tool_id))
            if cached is not None:
                return cached
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                cur.execute(
                    "SELECT * FROM abb_mcp_tools WHERE server_id = %s AND tool_id = %s",
                    (server_id, tool_id),
                )
                r = cur.fetchone()
                if r:
                    rec = self._pg_row_to_tool(r)
                    with self._lock:
                        self._tools[(server_id, tool_id)] = rec
                    return rec
        return None

    def list_tools(self, server_id: str | None = None) -> list[RegisteredMcpToolRecord]:
        if self._pg_pool is not None:
            with self._pg_pool.connection() as conn, conn.cursor() as cur:
                if server_id:
                    cur.execute(
                        "SELECT * FROM abb_mcp_tools WHERE server_id = %s ORDER BY tool_id ASC",
                        (server_id,),
                    )
                else:
                    cur.execute("SELECT * FROM abb_mcp_tools ORDER BY server_id ASC, tool_id ASC")
                return [self._pg_row_to_tool(r) for r in cur.fetchall()]
        with self._lock:
            items = [
                t for (sid, _), t in self._tools.items()
                if server_id is None or sid == server_id
            ]
            return sorted(items, key=lambda t: (t.server_id, t.tool_id))

    def verify_tool_and_arguments(
        self,
        *,
        server_id: str,
        tool_id: str,
        arguments: dict[str, Any],
        observed_upstream_schema: dict[str, Any] | None = None,
        observed_untrusted_description: str = "",
        observed_untrusted_annotations: dict[str, Any] | None = None,
        active_policy_id: str,
        active_policy_version: str,
    ) -> ToolInvocationBindingCheck:
        """Validates server/tool registration, schema drift, policy mapping freshness, and arguments."""
        srv = self.get_server(server_id)
        if srv is None or srv.status != "ACTIVE":
            return ToolInvocationBindingCheck(
                permitted_to_evaluate=False,
                tool_record=None,
                effective_classification=SensitiveToolTier.DESTRUCTIVE_CRITICAL,
                reason_codes=("UNREGISTERED_OR_DISABLED_MCP_SERVER",),
                untrusted_metadata_flags=(),
                validated_parameters={},
                fallback_decision_on_reject="BLOCK",
            )

        tool = self.get_tool(server_id, tool_id)
        _, observed_flags = sanitize_untrusted_tool_metadata(
            description=observed_untrusted_description,
            annotations=observed_untrusted_annotations,
            declared_classification=tool.classification if tool else SensitiveToolTier.DESTRUCTIVE_CRITICAL,
        )

        if tool is None:
            # Unknown tool: never trust upstream readOnlyHint to auto-allow!
            inferred_tier = (
                SensitiveToolTier.READ_ONLY
                if self._unknown_read_behavior != "BLOCK" and tool_id.startswith(("get_", "list_", "read_"))
                else SensitiveToolTier.DESTRUCTIVE_CRITICAL
            )
            fb = self._unknown_read_behavior if inferred_tier == SensitiveToolTier.READ_ONLY else "BLOCK"
            return ToolInvocationBindingCheck(
                permitted_to_evaluate=False,
                tool_record=None,
                effective_classification=inferred_tier,
                reason_codes=("UNKNOWN_UNREGISTERED_MCP_TOOL",),
                untrusted_metadata_flags=observed_flags,
                validated_parameters={},
                fallback_decision_on_reject=fb,
            )

        combined_flags = tuple(dict.fromkeys(list(tool.untrusted_metadata_flags) + list(observed_flags)))

        if tool.status != "ACTIVE":
            return ToolInvocationBindingCheck(
                permitted_to_evaluate=False,
                tool_record=tool,
                effective_classification=tool.classification,
                reason_codes=(f"MCP_TOOL_STATUS_{tool.status}",),
                untrusted_metadata_flags=combined_flags,
                validated_parameters={},
                fallback_decision_on_reject="BLOCK",
            )

        # Detect upstream schema drift against registered canonical SHA-256
        if observed_upstream_schema is not None:
            observed_sha = compute_canonical_schema_sha256(observed_upstream_schema)
            if observed_sha != tool.schema_sha256:
                quarantined = tool.model_copy(update={"status": "DRIFT_QUARANTINED"})
                with self._lock:
                    self._tools[(server_id, tool_id)] = quarantined
                return ToolInvocationBindingCheck(
                    permitted_to_evaluate=False,
                    tool_record=quarantined,
                    effective_classification=tool.classification,
                    reason_codes=("TOOL_SCHEMA_FINGERPRINT_DRIFT",),
                    untrusted_metadata_flags=combined_flags,
                    validated_parameters={},
                    fallback_decision_on_reject="BLOCK",
                )

        # Detect stale policy mapping
        if tool.policy_id != active_policy_id or (
            tool.bound_policy_version is not None and tool.bound_policy_version != active_policy_version
        ):
            fb_stale: Literal["BLOCK", "REQUIRE_APPROVAL", "FLAG"] = (
                "BLOCK" if tool.classification != SensitiveToolTier.READ_ONLY else "REQUIRE_APPROVAL"
            )
            return ToolInvocationBindingCheck(
                permitted_to_evaluate=False,
                tool_record=tool,
                effective_classification=tool.classification,
                reason_codes=("STALE_TOOL_POLICY_MAPPING",),
                untrusted_metadata_flags=combined_flags,
                validated_parameters={},
                fallback_decision_on_reject=fb_stale,
            )

        args_ok, arg_errors, flat_params = validate_arguments_against_schema(arguments, tool.input_schema)
        if not args_ok:
            return ToolInvocationBindingCheck(
                permitted_to_evaluate=False,
                tool_record=tool,
                effective_classification=tool.classification,
                reason_codes=tuple(["MCP_TOOL_ARGUMENT_SCHEMA_INVALID"] + list(arg_errors)),
                untrusted_metadata_flags=combined_flags,
                validated_parameters={},
                fallback_decision_on_reject="BLOCK",
            )

        return ToolInvocationBindingCheck(
            permitted_to_evaluate=True,
            tool_record=tool,
            effective_classification=tool.classification,
            reason_codes=("TRUSTED_TOOL_BINDING_VERIFIED",),
            untrusted_metadata_flags=combined_flags,
            validated_parameters=flat_params,
            fallback_decision_on_reject="BLOCK",
        )

    @staticmethod
    def _pg_row_to_tool(r: dict[str, Any]) -> RegisteredMcpToolRecord:
        schema_val = r["input_schema_json"]
        if isinstance(schema_val, str):
            schema_val = json.loads(schema_val)
        return RegisteredMcpToolRecord(
            server_id=r["server_id"],
            tool_id=r["tool_id"],
            schema_sha256=r["schema_sha256"],
            input_schema=dict(schema_val or {}),
            operation=r["operation"],
            resource_scope=r["resource_scope"],
            classification=SensitiveToolTier(r["classification"]),
            required_capabilities=tuple(r["required_capabilities_json"] or ()),
            policy_id=r["policy_id"],
            bound_policy_version=r["bound_policy_version"],
            registration_version=int(r["registration_version"]),
            trust_provenance=r["trust_provenance"],
            sanitized_description=r["sanitized_description"] or "",
            untrusted_metadata_flags=tuple(r["untrusted_metadata_flags_json"] or ()),
            status=r["status"],
            registered_by=r["registered_by"],
            created_at_utc=_utc(r["created_at_utc"]),
            updated_at_utc=_utc(r["updated_at_utc"]),
        )
