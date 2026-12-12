from __future__ import annotations

import os

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from packages.observability import install_observability
from packages.internal_auth import (
    InternalServiceAuthMiddleware,
    get_allowed_internal_callers,
    get_internal_route_policy,
    get_internal_tenant_id,
)

from .dependencies import check_postgres, get_accounting_store
from .models import AuditRecord, DeleteInvoiceResult, Invoice
from .store import AccountingStore, InvoiceAlreadyDeletedError, InvoiceNotFoundError

app = FastAPI(
    title="Agent Black Box Demo Accounting Backend",
    version="0.4.0",
    description="Fake accounting system with an independent, hash-chained audit trail.",
)

install_observability(app, service_name="accounting-backend")

app.add_middleware(
    InternalServiceAuthMiddleware,
    protected_prefixes=('/invoices', '/audit', '/demo/reset'),
    allowed_service_identities=get_allowed_internal_callers("accounting-backend"),
    authorization_rules=get_internal_route_policy("accounting-backend"),
    expected_tenant_id=get_internal_tenant_id(),
)



@app.get("/")
def root() -> dict[str, str]:
    return {"name": "Demo Accounting Backend", "version": "0.4.0", "docs": "/docs"}


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health")
def health() -> dict[str, object]:
    try:
        postgres = check_postgres()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={"status": "degraded", "postgres": False, "error": exc.__class__.__name__},
        ) from exc
    return {"status": "ok", "postgres": postgres}


@app.get("/invoices", response_model=list[Invoice])
def list_invoices(store: AccountingStore = Depends(get_accounting_store)) -> list[Invoice]:
    return store.list_invoices()


@app.get("/invoices/{invoice_id}", response_model=Invoice)
def get_invoice(invoice_id: str, store: AccountingStore = Depends(get_accounting_store)) -> Invoice:
    invoice = store.get_invoice(invoice_id)
    if invoice is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "invoice_not_found", "invoice_id": invoice_id},
        )
    return invoice


@app.delete("/invoices/{invoice_id}", response_model=DeleteInvoiceResult)
def delete_invoice(
    invoice_id: str,
    actor_identity: str = Header(alias="X-Actor-Identity", min_length=1, max_length=256),
    run_id: str | None = Header(default=None, alias="X-Run-Id", max_length=256),
    request_id: str | None = Header(default=None, alias="X-Request-Id", max_length=256),
    store: AccountingStore = Depends(get_accounting_store),
) -> DeleteInvoiceResult:
    """Soft-delete an invoice and independently record the real state change."""
    try:
        return store.delete_invoice(
            invoice_id,
            actor_identity_id=actor_identity,
            run_id=run_id,
            request_id=request_id,
        )
    except InvoiceNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "invoice_not_found", "invoice_id": invoice_id},
        ) from exc
    except InvoiceAlreadyDeletedError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"error": "invoice_already_deleted", "invoice_id": invoice_id},
        ) from exc


@app.get("/audit", response_model=list[AuditRecord])
def list_audit(
    resource_id: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    store: AccountingStore = Depends(get_accounting_store),
) -> list[AuditRecord]:
    return store.list_audit(resource_id=resource_id, limit=limit)


@app.get("/audit/{audit_id}", response_model=AuditRecord)
def get_audit(audit_id: str, store: AccountingStore = Depends(get_accounting_store)) -> AuditRecord:
    audit = store.get_audit(audit_id)
    if audit is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "audit_not_found", "audit_id": audit_id},
        )
    return audit


@app.post("/demo/reset", response_model=Invoice)
def reset_demo_state(
    reset_token: str = Header(alias="X-Demo-Reset-Token", min_length=1, max_length=256),
    store: AccountingStore = Depends(get_accounting_store),
) -> Invoice:
    """Reset only the repository's fake accounting state for a repeatable demo.

    This endpoint is intentionally demo-only and protected by a shared local token.
    """
    reset_enabled = os.getenv("DEMO_RESET_ENABLED", "true").strip().lower() in {"1", "true", "yes", "on"}
    if not reset_enabled:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"error": "demo_reset_disabled"},
        )

    expected = os.getenv("DEMO_RESET_TOKEN", "demo_reset_dev")
    if reset_token != expected:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"error": "invalid_demo_reset_token"})
    return store.reset_demo_state()
