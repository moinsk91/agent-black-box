# High-level product overview

This is a **non-operational overview** of the product's current investigative goals, not a detailed deployment diagram.

AI agent / MCP tool activity
    -> Observation and event correlation
    -> Provisional detections
    -> Incident investigation views
    -> Causal graphs

The demonstration helps a human analyst explore how tool activity relates to identities, resources, and the surrounding incident timeline. It does not add an enforcement gateway to the protected execution path.

## Future concept, not available today

A separately reviewed opt-in runtime policy gateway may be evaluated in a future V2 prototype. That would require execution-path integration, identity binding, fail-safe rules, safe approvals, bypass testing, and rollback validation. None of those controls should be assumed to exist in Closed Beta V1.

This document intentionally omits private architecture details, endpoints, secrets, customer records, and infrastructure topology.
