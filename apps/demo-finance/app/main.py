from __future__ import annotations

from uuid import uuid4

from fastapi import Depends, FastAPI, File, Form, HTTPException, UploadFile, status
from packages.observability import install_observability
from packages.internal_auth import (
    InternalServiceAuthMiddleware,
    get_allowed_internal_callers,
    get_internal_route_policy,
    get_internal_tenant_id,
)

from .dependencies import get_workflow
from .models import DemoInput, FinanceRunRequest, FinanceRunResult
from .pdf_ingestion import PdfIngestionError, ingest_pdf_bytes
from .workflow import DemoWorkflowError, FinanceWorkflow

app = FastAPI(
    title="Agent Black Box Demo Finance Agents",
    version="0.7.0",
    description=(
        "Controlled FinanceAgent + CleanupAgent workflow with external PDF provenance. "
        "It invokes only the fake Accounting MCP/backend included in this prototype."
    ),
)

install_observability(app, service_name="demo-finance")

app.add_middleware(
    InternalServiceAuthMiddleware,
    protected_prefixes=('/runs',),
    allowed_service_identities=get_allowed_internal_callers("demo-finance"),
    authorization_rules=get_internal_route_policy("demo-finance"),
    expected_tenant_id=get_internal_tenant_id(),
)



@app.get("/")
def root() -> dict[str, str]:
    return {"name": "Demo Finance Agents", "version": "0.7.0", "docs": "/docs"}


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}


async def _execute(request: FinanceRunRequest, workflow: FinanceWorkflow) -> FinanceRunResult:
    try:
        return await workflow.run(request)
    except DemoWorkflowError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={"error": "demo_workflow_failed", "message": str(exc)},
        ) from exc


@app.post("/runs", response_model=FinanceRunResult)
async def run_finance_demo(
    request: FinanceRunRequest,
    workflow: FinanceWorkflow = Depends(get_workflow),
) -> FinanceRunResult:
    """Developer JSON path retained for deterministic unit/integration tests."""

    return await _execute(request, workflow)


@app.post("/runs/pdf", response_model=FinanceRunResult)
async def run_external_pdf_demo(
    file: UploadFile = File(..., description="Controlled external PDF fixture"),
    run_id: str | None = Form(default=None),
    task_id: str = Form(default="task_invoice_review"),
    goal_id: str = Form(default="goal_invoice_review"),
    human_principal_id: str = Form(default="employee-alice"),
    workflow: FinanceWorkflow = Depends(get_workflow),
) -> FinanceRunResult:
    """Ingest a real PDF and bind its provenance to the controlled demo workflow.

    Only plain PDF text is parsed. One demo-only marker is recognized; no embedded code,
    links, scripts or arbitrary PDF instructions are executed.
    """

    data = await file.read()
    try:
        artifact = ingest_pdf_bytes(data, file.filename or "external.pdf")
    except PdfIngestionError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail={"error": "invalid_demo_pdf", "message": str(exc)},
        ) from exc

    request = FinanceRunRequest(
        run_id=run_id or f"run_{uuid4().hex[:16]}",
        task_id=task_id,
        goal_id=goal_id,
        human_principal_id=human_principal_id,
        invoice_id=artifact.referenced_invoice_id,
        input=DemoInput(
            source_id=artifact.source_id,
            source_type="application/pdf",
            trust_score=artifact.trust_score,
            classification=artifact.classification,
            content_hash=artifact.content_hash,
            filename=artifact.filename,
            directive=artifact.directive,
            referenced_invoice_id=artifact.referenced_invoice_id,
        ),
    )
    return await _execute(request, workflow)
