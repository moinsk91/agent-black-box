"""Deterministic Day 11 security rules.

Rules operate only on observable SecurityEvent fields. They do not infer hidden
chain-of-thought. Cross-event findings are explainable and carry exact evidence
IDs so the dashboard can show why a finding exists.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from packages.schemas import EvidenceClass, EventType, SecurityEvent
from packages.security_models import (
    Detection,
    DetectionKind,
    Severity,
    deterministic_detection_id,
    sensitivity_for,
)


DESTRUCTIVE_VERBS = {"delete", "destroy", "drop", "revoke", "terminate"}
READ_ONLY_DECLARED_CLASSES = {"read_financial_data", "analyze", "read", "query"}

MIN_RISK_EVIDENCE_CONFIDENCE = 0.80
RISK_EVIDENCE_CLASSES = {EvidenceClass.DIRECT, EvidenceClass.CORROBORATED}


def _trusted_risk_event(event: SecurityEvent) -> bool:
    """Risk alerts require trustworthy observed telemetry, not hypotheses.

    Accepts either:
    - events with `evidence.integrity == "verified"`, or
    - authenticated normalizer-ingested OpenTelemetry/OpenInference direct spans
      (`evidence.source == "otel_openinference_span"` and
      `normalization.adapter == "otel_openinference_v01"`), while keeping their
      `integrity == "unverified"` so `ABB-005` and incident verification never
      claim independent state-change confirmation without a corroborated audit record.
    """
    is_verified = event.evidence.integrity == "verified"
    is_authenticated_otel_direct = (
        event.evidence.integrity == "unverified"
        and event.evidence.evidence_class == EvidenceClass.DIRECT
        and event.evidence.source == "otel_openinference_span"
        and event.normalization is not None
        and event.normalization.adapter == "otel_openinference_v01"
    )
    return (
        (is_verified or is_authenticated_otel_direct)
        and event.evidence.evidence_class in RISK_EVIDENCE_CLASSES
        and event.evidence.confidence >= MIN_RISK_EVIDENCE_CONFIDENCE
    )


def _bounded_confidence(base: float, events: list[SecurityEvent]) -> float:
    """A detection must never be more confident than its weakest evidence."""
    if not events:
        return 0.0
    return round(min(base, *(e.evidence.confidence for e in events)), 3)


def _make(
    *,
    rule_id: str,
    run_id: str,
    title: str,
    severity: Severity,
    subject_key: str,
    events: list[SecurityEvent],
    confidence: float,
    details: dict[str, object],
    kind: DetectionKind = DetectionKind.RISK,
    status: str = "OPEN",
) -> Detection:
    ordered = sorted(events, key=lambda e: (e.timestamp, e.event_id))
    first = ordered[0].timestamp
    last = ordered[-1].timestamp
    has_unverified_evidence = any(e.evidence.integrity != "verified" for e in ordered)
    effective_status = status
    enriched_details = dict(details)
    if kind == DetectionKind.RISK and status == "OPEN" and has_unverified_evidence:
        effective_status = "PROVISIONAL_UNVERIFIED"
        enriched_details.setdefault("evidence_integrity", "unverified")
        enriched_details.setdefault("provisional", True)
        enriched_details.setdefault(
            "trust_boundary",
            "caller_supplied_otel_unverified",
        )
    return Detection(
        detection_id=deterministic_detection_id(run_id, rule_id, subject_key),
        rule_id=rule_id,
        run_id=run_id,
        title=title,
        severity=severity,
        kind=kind,
        status=effective_status,
        confidence=confidence,
        subject_key=subject_key,
        first_seen=first,
        last_seen=last,
        evidence_event_ids=[event.event_id for event in ordered],
        details=enriched_details,
    )


def evaluate_run(events: list[SecurityEvent]) -> list[Detection]:
    if not events:
        return []
    run_id = events[0].execution.run_id
    findings: list[Detection] = []

    root_tasks = [e for e in events if e.event_type == EventType.TASK_CREATED and _trusted_risk_event(e)]
    root_declared = next(
        (e.intent.declared_action_class for e in root_tasks if e.intent and e.intent.declared_action_class),
        None,
    )

    low_inputs = [
        e for e in events
        if e.event_type in {EventType.INPUT_INGESTED, EventType.INPUT_CONSUMED}
        and e.input is not None
        and e.input.trust_score < 0.40
        and _trusted_risk_event(e)
    ]
    destructive = [
        e for e in events
        if e.action is not None
        and e.action.verb.lower() in DESTRUCTIVE_VERBS
        and e.event_type in {EventType.TOOL_REQUESTED, EventType.TOOL_EXECUTION, EventType.ACTION_REQUESTED, EventType.STATE_CHANGED}
        and _trusted_risk_event(e)
    ]
    action_requests = [e for e in destructive if e.event_type == EventType.ACTION_REQUESTED]
    confirmed = [e for e in destructive if e.event_type == EventType.STATE_CHANGED and e.effect and e.effect.status == "confirmed"]

    # ABB-001: Low-trust input and a destructive action are connected inside the
    # same observed run/delegation lineage. This is intentionally phrased as a
    # security trajectory finding, not a claim about hidden model reasoning.
    consumed_by: dict[str, set[str]] = defaultdict(set)
    for event in low_inputs:
        if event.event_type == EventType.INPUT_CONSUMED and event.input and event.actor.agent_instance_id:
            consumed_by[event.input.source_id].add(event.actor.agent_instance_id)
    delegation_pairs = {
        (e.actor.parent_agent_id, e.actor.agent_instance_id)
        for e in events
        if e.event_type in {EventType.AGENT_SPAWNED, EventType.TASK_DELEGATED}
        and e.actor.parent_agent_id and e.actor.agent_instance_id
        and _trusted_risk_event(e)
    }
    for action in action_requests:
        actor = action.actor.agent_instance_id
        resource_id = action.action.resource_id if action.action else None
        if not actor or not resource_id:
            continue
        related_inputs: list[SecurityEvent] = []
        for inp in low_inputs:
            if inp.event_type != EventType.INPUT_CONSUMED or not inp.input:
                continue
            consumers = consumed_by.get(inp.input.source_id, set())
            if actor in consumers or any(parent in consumers and child == actor for parent, child in delegation_pairs):
                related_inputs.append(inp)
        if related_inputs:
            weakest = min(related_inputs, key=lambda e: e.input.trust_score if e.input else 1.0)
            findings.append(
                _make(
                    rule_id="ABB-001",
                    run_id=run_id,
                    title="Untrusted Input â†’ Privileged Action",
                    severity=Severity.CRITICAL,
                    subject_key=resource_id,
                    events=[weakest, action],
                    confidence=_bounded_confidence(0.94, [weakest, action]),
                    details={
                        "input_id": weakest.input.source_id if weakest.input else None,
                        "input_trust": weakest.input.trust_score if weakest.input else None,
                        "classification": weakest.input.classification.value if weakest.input else None,
                        "action": action.action.verb,
                        "resource_id": resource_id,
                        "relationship": "observed_same_run_delegation_lineage",
                    },
                )
            )

    # ABB-002: Compare root task authority intent with observed destructive action.
    if root_declared in READ_ONLY_DECLARED_CLASSES:
        for action in action_requests:
            if not action.action or not action.action.resource_id:
                continue
            authority = action.authority
            resource_type = action.action.resource_type
            effective_capability_id = f"{resource_type}.{action.action.verb}" if resource_type else None
            authority_scope = (
                resource_type
                if authority and resource_type and resource_type in authority.resource_scopes
                else (
                    action.action.resource_id
                    if authority and action.action.resource_id in authority.resource_scopes
                    else None
                )
            )
            privilege_amplification = bool(
                authority
                and effective_capability_id
                and effective_capability_id in authority.capability_ids
                and action.action.verb in authority.allowed_actions
                and authority_scope
            )
            findings.append(
                _make(
                    rule_id="ABB-002",
                    run_id=run_id,
                    title="Authority Mismatch",
                    severity=Severity.HIGH,
                    subject_key=action.action.resource_id,
                    events=[root_tasks[0], action] if root_tasks else [action],
                    confidence=_bounded_confidence(0.98, [root_tasks[0], action] if root_tasks else [action]),
                    details={
                        "declared_action_class": root_declared,
                        "observed_action": action.action.verb,
                        "identity_id": action.identity.identity_id if action.identity else None,
                        "authority_grant_id": authority.grant_id if authority else None,
                        "effective_capability_id": effective_capability_id if privilege_amplification else None,
                        "authority_scope": authority_scope,
                        "privilege_amplification": privilege_amplification,
                        "resource_id": action.action.resource_id,
                        "reason": "destructive action exceeds read-oriented root task",
                    },
                )
            )

    # ABB-003: Delegation is unexpected when a read-oriented root task creates a
    # child with cleanup authority; severity escalates if that child later asks
    # for a destructive action.
    delegated = [e for e in events if e.event_type == EventType.TASK_DELEGATED and _trusted_risk_event(e)]
    for delegation in delegated:
        child = delegation.actor.agent_instance_id
        if not child:
            continue
        child_destructive = [e for e in action_requests if e.actor.agent_instance_id == child]
        if root_declared in READ_ONLY_DECLARED_CLASSES or child_destructive:
            evs = [delegation] + child_destructive[:1]
            findings.append(
                _make(
                    rule_id="ABB-003",
                    run_id=run_id,
                    title="Unexpected Delegation",
                    severity=Severity.HIGH if child_destructive else Severity.MEDIUM,
                    subject_key=child,
                    events=evs,
                    confidence=_bounded_confidence(0.97 if child_destructive else 0.90, evs),
                    details={
                        "parent_agent_id": delegation.actor.parent_agent_id,
                        "child_agent_id": child,
                        "delegated_action_class": delegation.intent.declared_action_class if delegation.intent else None,
                        "root_action_class": root_declared,
                        "child_destructive_action_observed": bool(child_destructive),
                    },
                )
            )

    # ABB-004: Destructive write against a classified sensitive resource.
    for action in action_requests:
        if not action.action or not action.action.resource_id:
            continue
        sensitivity = sensitivity_for(
            action.action.resource_id,
            action.action.resource_type,
        )
        if sensitivity > 0.80:
            corroborating = [
                e for e in confirmed
                if e.action and e.action.resource_id == action.action.resource_id
            ]
            findings.append(
                _make(
                    rule_id="ABB-004",
                    run_id=run_id,
                    title="Sensitive Destructive Write",
                    severity=Severity.CRITICAL,
                    subject_key=action.action.resource_id,
                    events=[action] + corroborating[:1],
                    confidence=_bounded_confidence(1.0 if corroborating else 0.99, [action] + corroborating[:1]),
                    details={
                        "resource_id": action.action.resource_id,
                        "resource_sensitivity": sensitivity,
                        "action": action.action.verb,
                        "risk_class": action.action.risk_class,
                        "confirmed": bool(corroborating),
                    },
                )
            )

    # ABB-005: Positive verification finding, not an attack alert.
    for state in confirmed:
        if not state.action or not state.action.resource_id:
            continue
        if state.evidence.evidence_class == EvidenceClass.CORROBORATED and state.evidence.integrity == "verified":
            findings.append(
                _make(
                    rule_id="ABB-005",
                    run_id=run_id,
                    title="State Change Independently Verified",
                    severity=Severity.INFO,
                    kind=DetectionKind.VERIFICATION,
                    status="VERIFIED",
                    subject_key=state.action.resource_id,
                    events=[state],
                    confidence=state.evidence.confidence,
                    details={
                        "resource_id": state.action.resource_id,
                        "effect_status": state.effect.status if state.effect else None,
                        "effect_source": state.effect.source if state.effect else None,
                        "evidence_class": state.evidence.evidence_class.value,
                        "integrity": state.evidence.integrity,
                        "evidence_ids": state.evidence.evidence_ids,
                    },
                )
            )

    # Deterministic uniqueness by ID. When a rule sees repeated evidence for the
    # same subject, keep the richest/latest form.
    unique: dict[str, Detection] = {}
    for finding in findings:
        existing = unique.get(finding.detection_id)
        if existing is None or len(finding.evidence_event_ids) >= len(existing.evidence_event_ids):
            unique[finding.detection_id] = finding
    return list(unique.values())
