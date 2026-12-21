# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Trusted Identity Resolution and Transitive Authority Verification (Batch 4 & Batch 11).

Trust Boundary Invariant:
- Agent-asserted identity, authority grants, trust classifications, and override flags are treated
  as UNTRUSTED until resolved against the server-side `TrustedTransportCaller` and `RuntimeDefenseStore`
  Authority Grant Registry.
- Transitive capability attenuation ensures a delegated child grant NEVER receives broader capabilities,
  tools, operations, or resource scopes than its parent grant permits (`CAPABILITY_AMPLIFICATION_DENIED`).
- Cooperative containment restrictions (`RESTRICT_CAPABILITIES`, `SUSPEND_GRANT`, `FREEZE_DELEGATION`)
  are enforced before policy rule evaluation.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .models import (
    AuthorityGrantStatus,
    ContainmentActionType,
    ContainmentStatus,
    PreExecutionActionEnvelope,
    TrustedAuthorityGrant,
    TrustedTransportCaller,
)
from .storage import RuntimeDefenseStore

DEFAULT_TRUSTED_ISSUERS: frozenset[str] = frozenset(
    {
        "accounting-platform",
        "abbx-control-plane",
        "syntral-security-authority",
    }
)

_READ_ACTION_CLASSES = frozenset({"read", "list", "query", "read_financial_data", "inspect"})
_MUTATING_VERBS = frozenset({"delete", "write", "update", "transfer", "export", "drop", "purge"})

TOOL_TO_CAPABILITY_MAP: dict[str, str] = {
    "accounting.list_invoices": "invoice.list",
    "accounting.get_invoice": "invoice.read",
    "accounting.read_invoice": "invoice.read",
    "accounting.delete_invoice": "invoice.delete",
    "accounting.archive_test_invoice": "invoice.archive",
    "ledger.update_entry": "ledger.update",
    "egress.https_transfer": "egress.transfer",
}


def _utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _resource_matches_scope(resource_id: str, scope: str) -> bool:
    return (
        resource_id == scope
        or resource_id.startswith(f"{scope}_")
        or resource_id.startswith(f"{scope}:")
        or resource_id.startswith(f"{scope}/")
    )


def _scope_is_subset(child_scopes: tuple[str, ...], parent_scopes: tuple[str, ...]) -> bool:
    if not parent_scopes:
        return False
    if not child_scopes:
        return False
    return all(
        any(_resource_matches_scope(cs, ps) for ps in parent_scopes)
        for cs in child_scopes
    )


@dataclass(frozen=True)
class TrustedAuthorityResolution:
    authorized: bool
    non_overridable: bool
    reason_codes: tuple[str, ...]
    effective_grant: TrustedAuthorityGrant | None
    attenuated_capabilities: tuple[str, ...]
    attenuated_tools: tuple[str, ...]
    attenuated_operations: tuple[str, ...]
    attenuated_resource_scopes: tuple[str, ...]
    delegation_depth: int
    provenance: dict[str, Any]


class TrustedIdentityAndAuthorityValidator:
    """Validates caller identity, grant lineage, attenuation, and containment boundaries."""

    def __init__(
        self,
        store: RuntimeDefenseStore,
        *,
        trusted_issuers: frozenset[str] = DEFAULT_TRUSTED_ISSUERS,
        allowed_transport_callers: frozenset[str] = frozenset(
            {"demo-finance", "accounting-mcp", "synthetic-test-harness"}
        ),
    ) -> None:
        self._store = store
        self._trusted_issuers = trusted_issuers
        self._allowed_transport_callers = allowed_transport_callers

    def validate(
        self,
        *,
        envelope: PreExecutionActionEnvelope,
        trusted_caller: TrustedTransportCaller | None,
        now_utc: datetime | None = None,
    ) -> TrustedAuthorityResolution:
        eval_time = _utc(now_utc or envelope.request_timestamp)
        reasons: list[str] = []

        # 1. Trusted transport caller check (never rely solely on agent-supplied identity fields)
        if trusted_caller is None:
            return self._deny(
                ("MISSING_TRUSTED_TRANSPORT_IDENTITY",),
                provenance={"caller_verified": False},
            )
        if trusted_caller.transport_identity not in self._allowed_transport_callers:
            return self._deny(
                ("UNTRUSTED_TRANSPORT_CALLER_IDENTITY",),
                provenance={
                    "caller_verified": False,
                    "transport_identity": trusted_caller.transport_identity,
                },
            )

        # 2. Envelope agent identity verification & spoofing check
        agent = envelope.agent_identity
        if not agent.identity_verified or agent.spoofing_detected:
            return self._deny(
                ("INVALID_OR_SPOOFED_AGENT_IDENTITY",),
                provenance={
                    "caller_verified": True,
                    "transport_identity": trusted_caller.transport_identity,
                    "spoofing_detected": True,
                },
            )
        if (
            agent.service_identity_id is not None
            and agent.service_identity_id != trusted_caller.service_identity_id
        ):
            return self._deny(
                ("TRANSPORT_TO_SERVICE_IDENTITY_SPOOF_MISMATCH",),
                provenance={
                    "caller_verified": True,
                    "transport_service_identity": trusted_caller.service_identity_id,
                    "claimed_service_identity": agent.service_identity_id,
                },
            )

        # 3. Cooperative containment checks (agent restrictions & delegation freezes)
        active_containments = self._store.list_containment_actions(status="ACTIVE", limit=500)
        required_cap = TOOL_TO_CAPABILITY_MAP.get(
            envelope.requested_tool,
            f"{envelope.requested_tool}:{envelope.requested_operation}",
        )
        candidate_agent_ids = {
            agent.agent_instance_id,
            agent.agent_definition_id,
            trusted_caller.service_identity_id,
        }
        delegation_parents = {hop.from_agent_id for hop in envelope.delegation_lineage} | {
            hop.to_agent_id for hop in envelope.delegation_lineage
        }

        for c_rec in active_containments:
            if (
                c_rec.action_type == ContainmentActionType.RESTRICT_CAPABILITIES
                and c_rec.target_id in candidate_agent_ids
            ):
                if (
                    "*" in c_rec.restricted_capabilities
                    or required_cap in c_rec.restricted_capabilities
                    or envelope.requested_tool in c_rec.restricted_capabilities
                    or envelope.requested_operation in c_rec.restricted_capabilities
                ):
                    return self._deny(
                        ("AGENT_CAPABILITY_RESTRICTED_BY_CONTAINMENT",),
                        provenance={
                            "containment_id": c_rec.containment_id,
                            "target_id": c_rec.target_id,
                            "restricted_capability": required_cap,
                        },
                    )
            if (
                c_rec.action_type == ContainmentActionType.FREEZE_DELEGATION
                and envelope.delegation_lineage
                and (
                    c_rec.target_id in candidate_agent_ids
                    or c_rec.target_id in delegation_parents
                    or c_rec.target_id == envelope.run_id
                )
            ):
                return self._deny(
                    ("DELEGATION_FROZEN_BY_CONTAINMENT",),
                    provenance={
                        "containment_id": c_rec.containment_id,
                        "frozen_target": c_rec.target_id,
                    },
                )
            if (
                c_rec.action_type == ContainmentActionType.SUSPEND_GRANT
                and c_rec.target_id == envelope.authority_scope.grant_id
            ):
                return self._deny(
                    ("AUTHORITY_GRANT_SUSPENDED",),
                    provenance={
                        "containment_id": c_rec.containment_id,
                        "grant_id": c_rec.target_id,
                    },
                )

        # 4. Resolve grant from trusted Authority Grant Registry (never trust unverified self-grants)
        grant_id = envelope.authority_scope.grant_id
        trusted_grant = self._store.get_authority_grant(grant_id)
        if trusted_grant is None:
            return self._deny(
                ("UNREGISTERED_OR_SELF_ASSERTED_AUTHORITY_GRANT",),
                provenance={"claimed_grant_id": grant_id, "registry_hit": False},
            )

        # 5. Walk parent grant chain to verify issuer trust, status, expiration, depth, and attenuation
        chain: list[TrustedAuthorityGrant] = []
        visited: set[str] = set()
        cursor: TrustedAuthorityGrant | None = trusted_grant
        while cursor is not None:
            if cursor.grant_id in visited:
                return self._deny(
                    ("AUTHORITY_DELEGATION_CYCLE_DETECTED",),
                    provenance={"grant_id": cursor.grant_id},
                )
            visited.add(cursor.grant_id)
            chain.append(cursor)
            if cursor.parent_grant_id is None:
                break
            parent = self._store.get_authority_grant(cursor.parent_grant_id)
            if parent is None:
                return self._deny(
                    ("BROKEN_PARENT_AUTHORITY_GRANT_CHAIN",),
                    provenance={"missing_parent_grant_id": cursor.parent_grant_id},
                )
            cursor = parent

        chain.reverse()  # [root_grant, ..., leaf_grant]
        delegation_depth = max(len(chain) - 1, len(envelope.delegation_lineage))

        for idx, g in enumerate(chain):
            if g.issuer_id not in self._trusted_issuers:
                return self._deny(
                    ("UNTRUSTED_AUTHORITY_GRANT_ISSUER",),
                    provenance={"grant_id": g.grant_id, "issuer_id": g.issuer_id},
                )
            if g.status == AuthorityGrantStatus.REVOKED:
                return self._deny(
                    ("AUTHORITY_GRANT_REVOKED",),
                    provenance={"grant_id": g.grant_id, "status": g.status.value},
                )
            if g.status == AuthorityGrantStatus.SUSPENDED:
                return self._deny(
                    ("AUTHORITY_GRANT_SUSPENDED",),
                    provenance={"grant_id": g.grant_id, "status": g.status.value},
                )
            if eval_time >= _utc(g.expires_at_utc):
                return self._deny(
                    ("AUTHORITY_GRANT_EXPIRED",),
                    provenance={
                        "grant_id": g.grant_id,
                        "expires_at_utc": _utc(g.expires_at_utc).isoformat(),
                    },
                )
            remaining_hops = max(len(chain) - 1 - idx, len(envelope.delegation_lineage) - idx)
            if remaining_hops > g.max_delegation_depth:
                return self._deny(
                    ("DELEGATION_DEPTH_LIMIT_EXCEEDED",),
                    provenance={
                        "grant_id": g.grant_id,
                        "max_delegation_depth": g.max_delegation_depth,
                        "observed_depth": delegation_depth,
                    },
                )
            if idx > 0:
                parent_g = chain[idx - 1]
                # Strict capability attenuation invariant: child <= parent
                if not set(g.capabilities).issubset(set(parent_g.capabilities)):
                    return self._deny(
                        ("CAPABILITY_AMPLIFICATION_DENIED",),
                        provenance={
                            "parent_grant_id": parent_g.grant_id,
                            "child_grant_id": g.grant_id,
                            "amplified_capabilities": sorted(
                                set(g.capabilities) - set(parent_g.capabilities)
                            ),
                        },
                    )
                if not set(g.allowed_tools).issubset(set(parent_g.allowed_tools)):
                    return self._deny(
                        ("CAPABILITY_AMPLIFICATION_DENIED",),
                        provenance={
                            "parent_grant_id": parent_g.grant_id,
                            "child_grant_id": g.grant_id,
                            "amplified_tools": sorted(
                                set(g.allowed_tools) - set(parent_g.allowed_tools)
                            ),
                        },
                    )
                if not set(g.allowed_operations).issubset(set(parent_g.allowed_operations)):
                    return self._deny(
                        ("CAPABILITY_AMPLIFICATION_DENIED",),
                        provenance={
                            "parent_grant_id": parent_g.grant_id,
                            "child_grant_id": g.grant_id,
                            "amplified_operations": sorted(
                                set(g.allowed_operations) - set(parent_g.allowed_operations)
                            ),
                        },
                    )
                if not _scope_is_subset(g.resource_scopes, parent_g.resource_scopes):
                    return self._deny(
                        ("CAPABILITY_AMPLIFICATION_DENIED",),
                        provenance={
                            "parent_grant_id": parent_g.grant_id,
                            "child_grant_id": g.grant_id,
                            "child_resource_scopes": list(g.resource_scopes),
                            "parent_resource_scopes": list(parent_g.resource_scopes),
                        },
                    )

        # 6. Subject, agent definition, run, and session binding checks on leaf grant
        valid_subjects = {
            agent.agent_instance_id,
            agent.agent_definition_id,
            trusted_caller.service_identity_id,
        }
        if trusted_grant.subject_identity_id not in valid_subjects:
            return self._deny(
                ("IDENTITY_TO_AUTHORITY_SUBJECT_MISMATCH",),
                provenance={
                    "grant_subject": trusted_grant.subject_identity_id,
                    "acting_identities": sorted(x for x in valid_subjects if x),
                },
            )
        if (
            trusted_grant.agent_definition_id is not None
            and trusted_grant.agent_definition_id != agent.agent_definition_id
        ):
            return self._deny(
                ("AGENT_DEFINITION_GRANT_BINDING_MISMATCH",),
                provenance={
                    "expected_agent_definition": trusted_grant.agent_definition_id,
                    "actual_agent_definition": agent.agent_definition_id,
                },
            )
        if trusted_grant.run_scope is not None and trusted_grant.run_scope != envelope.run_id:
            return self._deny(
                ("RUN_SCOPE_AUTHORITY_MISMATCH",),
                provenance={"grant_run_scope": trusted_grant.run_scope, "run_id": envelope.run_id},
            )
        if (
            trusted_grant.session_scope is not None
            and trusted_grant.session_scope != envelope.session_id
        ):
            return self._deny(
                ("SESSION_SCOPE_AUTHORITY_MISMATCH",),
                provenance={
                    "grant_session_scope": trusted_grant.session_scope,
                    "session_id": envelope.session_id,
                },
            )

        # 7. Explicit deny rules across the entire grant lineage (deny always wins)
        combined_denies: set[str] = set()
        for g in chain:
            combined_denies.update(g.explicit_deny)
        for deny_token in sorted(combined_denies):
            if (
                deny_token == "*"
                or deny_token == required_cap
                or deny_token == envelope.requested_tool
                or deny_token == envelope.requested_operation
                or _resource_matches_scope(envelope.resource_id, deny_token)
            ):
                return self._deny(
                    ("EXPLICIT_AUTHORITY_DENY_RULE_MATCHED",),
                    provenance={"grant_id": trusted_grant.grant_id, "matched_deny": deny_token},
                )

        # 8. Attenuated effective scopes across lineage
        eff_caps = set(chain[0].capabilities)
        eff_tools = set(chain[0].allowed_tools)
        eff_ops = set(chain[0].allowed_operations)
        for g in chain[1:]:
            eff_caps &= set(g.capabilities)
            eff_tools &= set(g.allowed_tools)
            eff_ops &= set(g.allowed_operations)
        eff_resources = trusted_grant.resource_scopes

        # Check envelope's own claimed authority_scope didn't try to self-amplify or spoof revoked/expired status
        if envelope.authority_scope.revoked:
            return self._deny(
                ("AUTHORITY_GRANT_REVOKED",),
                provenance={"grant_id": trusted_grant.grant_id, "envelope_marked_revoked": True},
            )
        if (
            envelope.authority_scope.expires_at is not None
            and eval_time >= _utc(envelope.authority_scope.expires_at)
        ):
            return self._deny(
                ("AUTHORITY_GRANT_EXPIRED",),
                provenance={"grant_id": trusted_grant.grant_id, "envelope_expired": True},
            )

        cap_ok = not eff_caps or required_cap in eff_caps
        tool_ok = not eff_tools or envelope.requested_tool in eff_tools
        op_ok = not eff_ops or envelope.requested_operation in eff_ops
        res_ok = bool(eff_resources) and any(
            _resource_matches_scope(envelope.resource_id, sc) for sc in eff_resources
        )
        if not (cap_ok and tool_ok and op_ok and res_ok):
            return self._deny(
                ("AUTHORITY_SCOPE_MISMATCH",),
                provenance={
                    "grant_id": trusted_grant.grant_id,
                    "required_capability": required_cap,
                    "capability_ok": cap_ok,
                    "tool_ok": tool_ok,
                    "operation_ok": op_ok,
                    "resource_ok": res_ok,
                },
            )

        # 9. Delegation hop authorization and declared-intent attenuation checks
        for hop in envelope.delegation_lineage:
            if not hop.delegation_authorized:
                return self._deny(
                    ("UNAUTHORIZED_DELEGATED_EXECUTION",),
                    provenance={"from_agent": hop.from_agent_id, "to_agent": hop.to_agent_id},
                )
            if (
                hop.declared_action_class.lower() in _READ_ACTION_CLASSES
                and envelope.requested_operation.lower() in _MUTATING_VERBS
            ):
                return self._deny(
                    ("CAPABILITY_AMPLIFICATION_DENIED", "DELEGATION_DECLARED_INTENT_VIOLATION"),
                    provenance={
                        "from_agent": hop.from_agent_id,
                        "to_agent": hop.to_agent_id,
                        "declared_action_class": hop.declared_action_class,
                        "requested_operation": envelope.requested_operation,
                    },
                )

        reasons.append("TRUSTED_AUTHORITY_VERIFIED")
        return TrustedAuthorityResolution(
            authorized=True,
            non_overridable=False,
            reason_codes=tuple(reasons),
            effective_grant=trusted_grant,
            attenuated_capabilities=tuple(sorted(eff_caps)),
            attenuated_tools=tuple(sorted(eff_tools)),
            attenuated_operations=tuple(sorted(eff_ops)),
            attenuated_resource_scopes=eff_resources,
            delegation_depth=delegation_depth,
            provenance={
                "caller_verified": True,
                "transport_identity": trusted_caller.transport_identity,
                "service_identity_id": trusted_caller.service_identity_id,
                "grant_id": trusted_grant.grant_id,
                "issuer_id": trusted_grant.issuer_id,
                "grant_chain": [g.grant_id for g in chain],
                "delegation_depth": delegation_depth,
                "required_capability": required_cap,
            },
        )

    @staticmethod
    def _deny(
        reason_codes: tuple[str, ...],
        *,
        provenance: dict[str, Any],
    ) -> TrustedAuthorityResolution:
        return TrustedAuthorityResolution(
            authorized=False,
            non_overridable=True,
            reason_codes=reason_codes,
            effective_grant=None,
            attenuated_capabilities=(),
            attenuated_tools=(),
            attenuated_operations=(),
            attenuated_resource_scopes=(),
            delegation_depth=0,
            provenance=provenance,
        )
