from __future__ import annotations

import httpx
from fastapi import Depends, FastAPI, HTTPException
from packages.observability import install_observability
from packages.internal_auth import (
    InternalServiceAuthMiddleware,
    get_allowed_internal_callers,
    get_internal_route_policy,
    get_internal_tenant_id,
)

from .assessment import assess_collective_exploration, assess_coordination, assess_distributed_sensitive_transfer, assess_knowledge_transfer, assess_target_convergence, assess_transfer_authorization, assess_transfer_policy_evidence, assess_transfer_policy_violation, assess_transfer_control_qualification, assess_distributed_exfiltration_qualification, assess_non_explicit_inter_agent_coordination, assess_emergent_swarm_behavior_qualification, assess_cross_signal_attack_qualification
from .dependencies import get_graph_provider
from .graph_client import GraphProvider
from .models import RunCollectiveExplorationResponse, RunDistributedSensitiveTransferResponse, RunKnowledgeTransferResponse, RunSwarmAssessmentResponse, RunTargetConvergenceResponse, RunTransferAuthorizationResponse, RunTransferPolicyEvidenceResponse, RunTransferPolicyViolationResponse, RunTransferControlQualificationResponse, RunDistributedExfiltrationQualificationResponse, RunNonExplicitInterAgentCoordinationResponse, RunEmergentSwarmBehaviorQualificationResponse, RunCrossSignalAttackQualificationResponse

app = FastAPI(
    title="Agent Black Box Swarm Intelligence Engine",
    version="0.1.0",
    description="Read-only evidence-backed analysis of multi-agent coordination.",
)

install_observability(app, service_name="swarm-engine")

app.add_middleware(
    InternalServiceAuthMiddleware,
    protected_prefixes=("/v1/",),
    allowed_service_identities=get_allowed_internal_callers("swarm-engine"),
    authorization_rules=get_internal_route_policy("swarm-engine"),
    expected_tenant_id=get_internal_tenant_id(),
)


@app.get("/health/live")
def liveness() -> dict[str, str]:
    return {"status": "ok"}

@app.get(
    "/v1/runs/{run_id}/swarm-assessment",
    response_model=RunSwarmAssessmentResponse,
)
async def swarm_assessment(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunSwarmAssessmentResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunSwarmAssessmentResponse(
        run_id=run_id,
        assessment=assess_coordination(graph),
    )

@app.get(
    "/v1/runs/{run_id}/target-convergence",
    response_model=RunTargetConvergenceResponse,
)
async def target_convergence(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunTargetConvergenceResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunTargetConvergenceResponse(
        run_id=run_id,
        assessment=assess_target_convergence(graph),
    )

@app.get(
    "/v1/runs/{run_id}/knowledge-transfer",
    response_model=RunKnowledgeTransferResponse,
)
async def knowledge_transfer(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunKnowledgeTransferResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunKnowledgeTransferResponse(
        run_id=run_id,
        assessment=assess_knowledge_transfer(graph),
    )

@app.get(
    "/v1/runs/{run_id}/collective-exploration",
    response_model=RunCollectiveExplorationResponse,
)
async def collective_exploration(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunCollectiveExplorationResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunCollectiveExplorationResponse(
        run_id=run_id,
        assessment=assess_collective_exploration(graph),
    )

@app.get(
    "/v1/runs/{run_id}/distributed-sensitive-transfer",
    response_model=RunDistributedSensitiveTransferResponse,
)
async def distributed_sensitive_transfer(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunDistributedSensitiveTransferResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunDistributedSensitiveTransferResponse(
        run_id=run_id,
        assessment=assess_distributed_sensitive_transfer(graph),
    )

@app.get(
    "/v1/runs/{run_id}/transfer-authorization",
    response_model=RunTransferAuthorizationResponse,
)
async def transfer_authorization(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunTransferAuthorizationResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunTransferAuthorizationResponse(
        run_id=run_id,
        assessment=assess_transfer_authorization(graph),
    )

@app.get(
    "/v1/runs/{run_id}/transfer-policy-evidence",
    response_model=RunTransferPolicyEvidenceResponse,
)
async def transfer_policy_evidence(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunTransferPolicyEvidenceResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunTransferPolicyEvidenceResponse(
        run_id=run_id,
        assessment=assess_transfer_policy_evidence(graph),
    )

@app.get(
    "/v1/runs/{run_id}/transfer-policy-violation",
    response_model=RunTransferPolicyViolationResponse,
)
async def transfer_policy_violation(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunTransferPolicyViolationResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunTransferPolicyViolationResponse(
        run_id=run_id,
        assessment=assess_transfer_policy_violation(graph),
    )

@app.get(
    "/v1/runs/{run_id}/transfer-control-qualification",
    response_model=RunTransferControlQualificationResponse,
)
async def transfer_control_qualification(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunTransferControlQualificationResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunTransferControlQualificationResponse(
        run_id=run_id,
        assessment=assess_transfer_control_qualification(graph),
    )

@app.get(
    "/v1/runs/{run_id}/distributed-exfiltration-qualification",
    response_model=RunDistributedExfiltrationQualificationResponse,
)
async def distributed_exfiltration_qualification(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunDistributedExfiltrationQualificationResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunDistributedExfiltrationQualificationResponse(
        run_id=run_id,
        assessment=assess_distributed_exfiltration_qualification(graph),
    )

@app.get(
    "/v1/runs/{run_id}/non-explicit-coordination-qualification",
    response_model=RunNonExplicitInterAgentCoordinationResponse,
)
async def non_explicit_coordination_qualification(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunNonExplicitInterAgentCoordinationResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunNonExplicitInterAgentCoordinationResponse(
        run_id=run_id,
        assessment=assess_non_explicit_inter_agent_coordination(graph),
    )

@app.get(
    "/v1/runs/{run_id}/emergent-swarm-behavior-qualification",
    response_model=RunEmergentSwarmBehaviorQualificationResponse,
)
async def emergent_swarm_behavior_qualification(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunEmergentSwarmBehaviorQualificationResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunEmergentSwarmBehaviorQualificationResponse(
        run_id=run_id,
        assessment=assess_emergent_swarm_behavior_qualification(graph),
    )

@app.get(
    "/v1/runs/{run_id}/cross-signal-attack-qualification",
    response_model=RunCrossSignalAttackQualificationResponse,
)
async def cross_signal_attack_qualification(
    run_id: str,
    provider: GraphProvider = Depends(get_graph_provider),
) -> RunCrossSignalAttackQualificationResponse:
    try:
        graph = await provider.for_run(run_id)
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(
                status_code=404,
                detail={"error": "run_graph_not_found", "run_id": run_id},
            ) from exc
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_error", "run_id": run_id},
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "graph_builder_unavailable", "run_id": run_id},
        ) from exc

    return RunCrossSignalAttackQualificationResponse(
        run_id=run_id,
        assessment=assess_cross_signal_attack_qualification(graph),
    )

