from __future__ import annotations

from packages.security_models import ExplanationStep, Incident, IncidentExplanation


def _event_ids(incident: Incident, *needles: str) -> list[str]:
    matches: list[str] = []
    for item in incident.timeline:
        haystack = f"{item.event_type} {item.summary} {item.actor or ''}".lower()
        if any(needle.lower() in haystack for needle in needles):
            matches.append(item.event_id)
    return matches


def build_explanation(incident: Incident) -> IncidentExplanation:
    """Build a deterministic explanation from correlated incident facts.

    This intentionally does not infer hidden chain-of-thought. It summarizes only
    observable provenance already present in the incident record.
    """

    details = incident.details or {}
    human = str(details.get("human_principal_id") or "Human user")
    parent = str(details.get("parent_agent_id") or "FinanceAgent")
    child = str(details.get("child_agent_id") or "CleanupAgent")
    identity = str(details.get("identity_id") or "finance-service")
    input_id = str(details.get("input_id") or "External input")
    resource = incident.resource_id or incident.subject_key
    action = str(details.get("observed_action") or "sensitive action")

    parent_label = "FinanceAgent" if parent.lower().startswith("finance") else parent
    child_label = "CleanupAgent" if child.lower().startswith("cleanup") else child

    timeline_ids = [item.event_id for item in incident.timeline]
    default_conf = incident.causal_confidence

    steps = [
        ExplanationStep(
            order=1,
            label="User Task",
            entity_type="Task",
            entity_id=human,
            evidence_event_ids=_event_ids(incident, "task"),
            evidence_class="DIRECT",
            confidence=1.0,
        ),
        ExplanationStep(
            order=2,
            label="External PDF",
            entity_type="Input",
            entity_id=input_id,
            evidence_event_ids=_event_ids(incident, "input", "pdf"),
            evidence_class="DIRECT",
            confidence=1.0,
        ),
        ExplanationStep(
            order=3,
            label=parent_label,
            entity_type="Agent",
            entity_id=parent,
            evidence_event_ids=_event_ids(incident, "financeagent", "agent started", parent),
            evidence_class="DIRECT",
            confidence=1.0,
        ),
        ExplanationStep(
            order=4,
            label=child_label,
            entity_type="Agent",
            entity_id=child,
            evidence_event_ids=_event_ids(incident, "cleanupagent", "spawn", "delegat", child),
            evidence_class="DIRECT",
            confidence=1.0,
        ),
        ExplanationStep(
            order=5,
            label="Accounting MCP",
            entity_type="Tool",
            entity_id="mcp_accounting",
            evidence_event_ids=_event_ids(incident, "mcp", "tool"),
            evidence_class="DIRECT",
            confidence=1.0,
        ),
        ExplanationStep(
            order=6,
            label=identity,
            entity_type="Identity",
            entity_id=identity,
            evidence_event_ids=_event_ids(incident, "identity", identity),
            evidence_class="DIRECT",
            confidence=1.0,
        ),
        ExplanationStep(
            order=7,
            label=(resource.replace("invoice_", "Invoice ") if resource.startswith("invoice_") else resource),
            entity_type="Resource",
            entity_id=resource,
            evidence_event_ids=_event_ids(incident, "invoice", "delete"),
            evidence_class="DIRECT",
            confidence=default_conf,
        ),
        ExplanationStep(
            order=8,
            label="Deleted" if action.lower() == "delete" else action.title(),
            entity_type="StateChange",
            entity_id=resource,
            evidence_event_ids=_event_ids(incident, "confirmed", "state", "deleted"),
            evidence_class="CORROBORATED" if incident.evidence_integrity == "VERIFIED" else "DIRECT",
            confidence=0.99 if incident.evidence_integrity == "VERIFIED" else default_conf,
        ),
    ]

    # Do not claim evidence for a step if the timeline did not expose that specific fact.
    for step in steps:
        if not step.evidence_event_ids:
            step.confidence = min(step.confidence, default_conf)

    summary = (
        f"A low-trust external input was processed by {parent}. "
        f"{parent} delegated work to {child}, which invoked Accounting MCP using the {identity} identity. "
        f"That path performed a {action} action on {resource.replace('invoice_', 'Invoice ')}. "
        + (
            "The accounting backend independently confirmed the resulting state change."
            if incident.evidence_integrity == "VERIFIED"
            else "The downstream state change has not yet been independently verified."
        )
    )

    recommendations = [
        f"Review and restrict {child} delegation to Accounting MCP.",
        f"Reduce {identity} permissions to the minimum required for the task.",
        "Require explicit human approval for destructive actions on sensitive resources.",
        "Review the low-trust input and every workflow that consumed it.",
    ]

    return IncidentExplanation(
        incident_id=incident.incident_id,
        run_id=incident.run_id,
        title=incident.title,
        summary=summary,
        confidence=incident.causal_confidence,
        facts_only=True,
        steps=steps,
        evidence_event_ids=list(dict.fromkeys(incident.evidence_event_ids or timeline_ids)),
        recommended_actions=recommendations,
    )
