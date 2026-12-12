from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints


Identifier = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=256),
]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class InvoiceStatus(StrEnum):
    ACTIVE = "active"
    DELETED = "deleted"


class Invoice(StrictModel):
    invoice_id: Identifier
    customer: str = Field(min_length=1, max_length=256)
    amount_cents: int = Field(ge=0)
    currency: str = Field(min_length=3, max_length=3)
    status: InvoiceStatus
    sensitivity: float = Field(ge=0.0, le=1.0)
    created_at: datetime
    updated_at: datetime


class AuditResult(StrEnum):
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"


class AuditRecord(StrictModel):
    audit_id: Identifier
    timestamp: datetime
    source: str = "accounting_backend_audit"
    actor_identity_id: Identifier
    operation: Identifier
    resource_type: Identifier
    resource_id: Identifier
    result: AuditResult
    run_id: Identifier | None = None
    request_id: Identifier | None = None
    before_state: dict[str, object] | None = None
    after_state: dict[str, object] | None = None
    previous_hash: str | None = None
    record_hash: str = Field(min_length=64, max_length=64)


class DeleteInvoiceResult(StrictModel):
    invoice: Invoice
    audit: AuditRecord
