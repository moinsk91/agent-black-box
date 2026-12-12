"""Prototype resource sensitivity catalog.

Day 11 keeps sensitivity classification explicit and deterministic. In Phase 2
this becomes tenant configuration / CMDB / data-classification integration.
"""
from __future__ import annotations

DEFAULT_RESOURCE_SENSITIVITY = 0.50

RESOURCE_SENSITIVITY: dict[str, float] = {
    "invoice_7281": 0.92,
}

_HIGH_SENSITIVITY_PREFIXES: tuple[str, ...] = (
    "invoice",
    "payment",
    "ledger",
    "financial",
    "credential",
    "secret",
    "token",
    "key",
)

_ELEVATED_SENSITIVITY_PREFIXES: tuple[str, ...] = (
    "customer",
    "account",
    "user",
    "database",
    "db",
    "table",
    "record",
    "policy",
    "permission",
    "production",
    "prod",
)


def sensitivity_for(resource_id: str | None, resource_type: str | None = None) -> float:
    if not resource_id and not resource_type:
        return DEFAULT_RESOURCE_SENSITIVITY
    if resource_id and resource_id in RESOURCE_SENSITIVITY:
        return RESOURCE_SENSITIVITY[resource_id]

    candidates = [
        c.strip().lower()
        for c in (resource_id, resource_type)
        if isinstance(c, str) and c.strip()
    ]
    for token in candidates:
        prefix = token.split("_", 1)[0].split(":", 1)[0].split(".", 1)[0]
        if prefix in _HIGH_SENSITIVITY_PREFIXES or any(token.startswith(f"{p}_") for p in _HIGH_SENSITIVITY_PREFIXES):
            return 0.92
        if prefix in _ELEVATED_SENSITIVITY_PREFIXES or any(token.startswith(f"{p}_") for p in _ELEVATED_SENSITIVITY_PREFIXES):
            return 0.85

    return DEFAULT_RESOURCE_SENSITIVITY
