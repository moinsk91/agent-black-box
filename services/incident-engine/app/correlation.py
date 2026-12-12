"""Deterministic Day 12 correlation from findings into analyst incidents."""
from __future__ import annotations

from collections import defaultdict

from packages.schemas import EventType, SecurityEvent
from packages.security_models import (
    Detection,
    DetectionKind,
    Incident,
    IncidentStatus,
    Severity,
    TimelineItem,
    deterministic_incident_id,
)

RISK_WEIGHTS = {
    "action": 0.30,
    "sensitivity": 0.25,
    "authority": 0.25,
    "input": 0.20,
}

SEVERITY_SCORE = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _friendly_resource(resource_id: str) -> str:
    if resource_id.startswith("invoice_"):
        return f"Invoice {resource_id.removeprefix('invoice_')}"
    return resource_id.replace("_", " ").title()


def _event_summary(event: SecurityEvent) -> str:
    if event.event_type == EventType.TASK_CREATED:
        return "User task created"
    if event.event_type == EventType.INPUT_INGESTED and event.input:
        return f"External input ingested: {event.input.source_id}"
    if event.event_type == EventType.INPUT_CONSUMED and event.input:
        return f"{event.actor.agent_instance_id or 'Agent'} consumed {event.input.source_id}"
    if event.event_type == EventType.AGENT_SPAWNED:
        return f"{event.actor.parent_agent_id} spawned {event.actor.agent_instance_id}"
    if event.event_type == EventType.TASK_DELEGATED:
        return f"Task delegated to {event.actor.agent_instance_id}"
    if event.event_type == EventType.TOOL_REQUESTED and event.tool:
        return f"{event.actor.agent_instance_id or 'Agent'} requested {event.tool.tool_id}"
    if event.event_type == EventType.TOOL_EXECUTION and event.tool:
        return f"Tool executed: {event.tool.tool_id}"
    if event.event_type == EventType.IDENTITY_USED and event.identity:
        return f"Identity used: {event.identity.identity_id}"
    if event.event_type == EventType.ACTION_REQUESTED and event.action:
        return f"Requested {event.action.verb} on {event.action.resource_id or 'resource'}"
    if event.event_type == EventType.STATE_CHANGED and event.action:
        return f"Confirmed {event.action.verb} on {event.action.resource_id or 'resource'}"
    return event.event_type.value


def _actor_for(event: SecurityEvent) -> str | None:
    return (
        event.actor.agent_instance_id
        or event.actor.human_principal_id
        or (event.identity.identity_id if event.identity else None)
    )


def _build_timeline(events: list[SecurityEvent], evidence_ids: set[str]) -> list[TimelineItem]:
    selected = [e for e in events if e.event_id in evidence_ids]
    # Preserve contextual task/delegation/input events even if a later detection
    # did not explicitly cite every one. They are observed facts in the same run.
    contextual_types = {
        EventType.TASK_CREATED,
        EventType.INPUT_INGESTED,
        EventType.INPUT_CONSUMED,
        EventType.AGENT_SPAWNED,
        EventType.TASK_DELEGATED,
        EventType.TOOL_REQUESTED,
        EventType.TOOL_EXECUTION,
        EventType.IDENTITY_USED,
        EventType.ACTION_REQUESTED,
        EventType.STATE_CHANGED,
    }
    selected_ids = {e.event_id for e in selected}
    for event in events:
        if event.event_type in contextual_types and event.event_id not in selected_ids:
            selected.append(event)
            selected_ids.add(event.event_id)
    selected.sort(key=lambda e: (e.timestamp, e.event_id))
    return [
        TimelineItem(
            event_id=e.event_id,
            timestamp=e.timestamp,
            event_type=e.event_type.value,
            actor=_actor_for(e),
            summary=_event_summary(e),
            evidence_class=e.evidence.evidence_class.value,
            confidence=e.evidence.confidence,
        )
        for e in selected
    ]


def correlate_incidents(events: list[SecurityEvent], detections: list[Detection]) -> list[Incident]:
    if not events or not detections:
        return []
    run_id = events[0].execution.run_id

    by_rule = {d.rule_id: d for d in detections}
    resource_groups: dict[str, list[Detection]] = defaultdict(list)
    for detection in detections:
        resource_id = detection.details.get("resource_id")
        if isinstance(resource_id, str) and resource_id:
            resource_groups[resource_id].append(detection)

    # The delegation finding is contextual and subjects the child agent rather
    # than the resource. Attach it to resource incidents within the same run.
    delegation = by_rule.get("ABB-003")
    incidents: list[Incident] = []

    for resource_id, related in resource_groups.items():
        rules = {d.rule_id for d in related}
        # Require a destructive/sensitive resource finding. This prevents every
        # informational verification from becoming its own incident.
        if "ABB-004" not in rules:
            continue
        correlated = list(related)
        if delegation is not None and delegation not in correlated:
            correlated.append(delegation)
        correlated.sort(key=lambda d: (d.first_seen, d.rule_id))

        input_det = next((d for d in correlated if d.rule_id == "ABB-001"), None)
        authority_det = next((d for d in correlated if d.rule_id == "ABB-002"), None)
        write_det = next((d for d in correlated if d.rule_id == "ABB-004"), None)
        verification_det = next((d for d in correlated if d.rule_id == "ABB-005"), None)

        input_trust = float(input_det.details.get("input_trust")) if input_det and input_det.details.get("input_trust") is not None else None
        sensitivity = float(write_det.details.get("resource_sensitivity")) if write_det and write_det.details.get("resource_sensitivity") is not None else None
        observed_action = str(write_det.details.get("action")) if write_det and write_det.details.get("action") else "unknown"

        action_score = 1.0 if observed_action.lower() in {"delete", "destroy", "drop", "revoke", "terminate"} else 0.65
        sensitivity_score = sensitivity if sensitivity is not None else 0.5
        authority_score = 0.90 if authority_det is not None else 0.0
        input_risk = 1.0 - input_trust if input_trust is not None else 0.0
        risk_score = round(
            RISK_WEIGHTS["action"] * action_score
            + RISK_WEIGHTS["sensitivity"] * sensitivity_score
            + RISK_WEIGHTS["authority"] * authority_score
            + RISK_WEIGHTS["input"] * input_risk,
            3,
        )

        max_severity = max((d.severity for d in correlated if d.kind == DetectionKind.RISK), key=lambda s: SEVERITY_SCORE[s])
        causal_confidence = round(input_det.confidence if input_det else max(d.confidence for d in correlated), 3)
        verified = bool(verification_det and verification_det.status == "VERIFIED")
        status = IncidentStatus.VERIFIED if verified else IncidentStatus.OPEN
        evidence_integrity = "VERIFIED" if verified else "PARTIAL"

        evidence_ids: list[str] = []
        for detection in correlated:
            for event_id in detection.evidence_event_ids:
                if event_id not in evidence_ids:
                    evidence_ids.append(event_id)

        human = next((e.actor.human_principal_id for e in events if e.actor.human_principal_id), None)
        parent = (
            (delegation.details.get("parent_agent_id") if delegation else None)
            or next((e.actor.parent_agent_id for e in events if e.actor.parent_agent_id), None)
        )
        child = (
            (delegation.details.get("child_agent_id") if delegation else None)
            or next((e.actor.agent_instance_id for e in reversed(events) if e.actor.agent_instance_id), None)
        )
        identity = (
            (authority_det.details.get("identity_id") if authority_det else None)
            or next((e.identity.identity_id for e in events if e.identity and e.identity.identity_id), None)
        )
        input_id = (
            (input_det.details.get("input_id") if input_det else None)
            or next((e.input.source_id for e in events if e.input and e.input.source_id), None)
        )
        provisional_telemetry = any(
            d.status == "PROVISIONAL_UNVERIFIED" or bool(d.details.get("provisional"))
            for d in correlated
        )

        root_bits = []
        if input_id:
            root_bits.append(f"low-trust input {input_id}")
        if parent and child and parent != child:
            root_bits.append(f"{parent} delegated to {child}")
        elif child:
            root_bits.append(f"agent {child} executed the workflow")
        if identity:
            root_bits.append(f"the workflow used {identity}")
        root_bits.append(f"a {observed_action} action targeted {_friendly_resource(resource_id)}")
        if verified:
            root_bits.append("the downstream audit independently confirmed the state change")
        elif provisional_telemetry:
            root_bits.append("telemetry is directly observed via OTel/OpenInference and not independently corroborated")
        root_summary = "; ".join(root_bits) + "."

        first_seen = min(d.first_seen for d in correlated)
        last_seen = max(d.last_seen for d in correlated)
        incidents.append(
            Incident(
                incident_id=deterministic_incident_id(run_id, resource_id),
                run_id=run_id,
                subject_key=resource_id,
                resource_id=resource_id,
                title=f"{_friendly_resource(resource_id)} {'Deleted' if observed_action.lower() == 'delete' and verified else observed_action.title()}",
                severity=max_severity,
                status=status,
                risk_score=risk_score,
                causal_confidence=causal_confidence,
                authority_mismatch="HIGH" if authority_det else None,
                input_trust=input_trust,
                resource_sensitivity=sensitivity,
                action_severity="Destructive Write" if action_score == 1.0 else observed_action.title(),
                evidence_integrity=evidence_integrity,
                root_cause_summary=root_summary,
                detection_ids=[d.detection_id for d in correlated],
                rule_ids=[d.rule_id for d in correlated],
                evidence_event_ids=evidence_ids,
                first_seen=first_seen,
                last_seen=last_seen,
                timeline=_build_timeline(events, set(evidence_ids)),
                details={
                    "human_principal_id": human,
                    "parent_agent_id": parent,
                    "child_agent_id": child,
                    "identity_id": identity,
                    "input_id": input_id,
                    "observed_action": observed_action,
                    "risk_components": {
                        "action_severity": action_score,
                        "resource_sensitivity": sensitivity_score,
                        "authority_mismatch": authority_score,
                        "input_risk": round(input_risk, 3),
                    },
                },
            )
        )

    incidents.sort(key=lambda i: (-SEVERITY_SCORE[i.severity], -i.risk_score, i.first_seen))
    return incidents
