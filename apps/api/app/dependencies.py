import os
from functools import lru_cache

from packages.runtime_defense import (
    AdminPrincipal,
    DefenseConnectionPool,
    DefensePoolConfig,
    ExecutionJournalManager,
    InMemoryRuntimeDefenseStore,
    MockJwksEndpoint,
    MockSyntheticIdentityProviderAdapter,
    MultiAgentContainmentCoordinator,
    OidcHumanApproverVerifier,
    OperatingMode,
    PostgresRuntimeDefenseStore,
    ProductionEnforcementLockGuard,
    RuntimeDefenseCoordinator,
    RuntimeSwarmDefenseRegistry,
    SensitiveToolTier,
    ShadowEvaluationHarness,
    SyntheticSignedAgentIdentityProvider,
    SyntheticWorkerRuntimeIsolationAdapter,
    TenantTopologyIsolationGuard,
    TrustedMcpToolRegistry,
)

from .event_store import EventStore, PostgresEventStore
from .settings import get_settings


@lru_cache
def _postgres_event_store() -> PostgresEventStore:
    settings = get_settings()
    return PostgresEventStore(settings.postgres_dsn)


def get_event_store() -> EventStore:
    return _postgres_event_store()


@lru_cache
def _shared_defense_pg_pool() -> DefenseConnectionPool | None:
    backend = os.getenv("ABB_DEFENSE_STORE_BACKEND", "postgres").strip().lower()
    if backend == "memory":
        return None
    settings = get_settings()
    cfg = DefensePoolConfig(
        min_size=int(os.getenv("ABB_DEFENSE_POOL_MIN_SIZE", "2")),
        max_size=int(os.getenv("ABB_DEFENSE_POOL_MAX_SIZE", "16")),
        acquire_timeout_seconds=float(os.getenv("ABB_DEFENSE_POOL_TIMEOUT_SECONDS", "5.0")),
    )
    return DefenseConnectionPool(settings.postgres_dsn, cfg, auto_open=False, lazy_open=True)


@lru_cache
def _default_defense_coordinator() -> RuntimeDefenseCoordinator:
    ProductionEnforcementLockGuard.validate_startup_posture()
    TenantTopologyIsolationGuard.validate_deployment_topology()
    backend = os.getenv("ABB_DEFENSE_STORE_BACKEND", "postgres").strip().lower()
    raw_mode = os.getenv("ABB_RUNTIME_DEFENSE_DEFAULT_MODE", "observe").strip().upper()
    mode = OperatingMode(raw_mode)
    enable_synth = os.getenv("ABB_ENABLE_SYNTHETIC_ACTIVE_ENFORCEMENT", "false").strip().lower() in {
        "1",
        "true",
        "yes",
        "on",
    }
    if backend == "memory":
        return RuntimeDefenseCoordinator(
            InMemoryRuntimeDefenseStore(),
            mode=mode,
            enable_synthetic_active_enforcement=enable_synth,
            auto_bootstrap=True,
        )
    settings = get_settings()
    pool = _shared_defense_pg_pool()
    coord = RuntimeDefenseCoordinator(
        PostgresRuntimeDefenseStore(settings.postgres_dsn, pool=pool),
        mode=mode,
        enable_synthetic_active_enforcement=enable_synth,
        auto_bootstrap=False,
    )
    return coord


def get_defense_coordinator() -> RuntimeDefenseCoordinator:
    coord = _default_defense_coordinator()
    try:
        coord.bootstrap_defaults()
    except Exception:
        pass
    return coord


@lru_cache
def get_mcp_tool_registry() -> TrustedMcpToolRegistry:
    reg = TrustedMcpToolRegistry(pg_pool=_shared_defense_pg_pool())
    try:
        boot_admin = AdminPrincipal(principal_id="system-bootstrap", role="policy_admin")
        if reg.get_server("mcp_accounting") is None:
            reg.register_server(
                server_id="mcp_accounting",
                display_name="ABBX Synthetic Accounting MCP Server",
                transport="streamable_http",
                protocol_version="2025-03-26",
                endpoint_or_command="http://accounting-mcp:8500",
                admin=boot_admin,
            )
            reg.register_tool(
                server_id="mcp_accounting",
                tool_id="accounting.get_invoice",
                input_schema={"type": "object", "required": ["invoice_id"], "properties": {"invoice_id": {"type": "string"}}},
                operation="read",
                resource_scope="invoice",
                classification=SensitiveToolTier.READ_ONLY,
                required_capabilities=("invoice.read",),
                policy_id="abbx-default-shadow-policy",
                admin=boot_admin,
            )
            reg.register_tool(
                server_id="mcp_accounting",
                tool_id="accounting.delete_invoice",
                input_schema={"type": "object", "required": ["invoice_id"], "properties": {"invoice_id": {"type": "string"}}},
                operation="delete",
                resource_scope="invoice",
                classification=SensitiveToolTier.DESTRUCTIVE_CRITICAL,
                required_capabilities=("invoice.delete",),
                policy_id="abbx-default-shadow-policy",
                admin=boot_admin,
            )
    except Exception:
        pass
    return reg


@lru_cache
def get_execution_journal() -> ExecutionJournalManager:
    return ExecutionJournalManager(pg_pool=_shared_defense_pg_pool())


@lru_cache
def get_identity_revocation_adapter() -> MockSyntheticIdentityProviderAdapter:
    return MockSyntheticIdentityProviderAdapter(
        coordinator=_default_defense_coordinator(),
        pg_pool=_shared_defense_pg_pool(),
    )


@lru_cache
def get_runtime_isolation_adapter() -> SyntheticWorkerRuntimeIsolationAdapter:
    return SyntheticWorkerRuntimeIsolationAdapter(
        coordinator=_default_defense_coordinator(),
        pg_pool=_shared_defense_pg_pool(),
    )


@lru_cache
def get_multi_agent_containment_coordinator() -> MultiAgentContainmentCoordinator:
    return MultiAgentContainmentCoordinator(
        _default_defense_coordinator(),
        identity_adapter=get_identity_revocation_adapter(),
        isolation_adapter=get_runtime_isolation_adapter(),
    )


@lru_cache
def get_mock_oidc_jwks_endpoint() -> MockJwksEndpoint:
    return MockJwksEndpoint("https://oidc.synthetic.abbx.local", initial_kid="abbx-oidc-2026-k1")


@lru_cache
def get_mock_agent_idp_jwks_endpoint() -> MockJwksEndpoint:
    return MockJwksEndpoint("https://idp.synthetic.abbx.local", initial_kid="abbx-idp-2026-k1")


@lru_cache
def get_agent_identity_provider() -> SyntheticSignedAgentIdentityProvider:
    jwks = get_mock_agent_idp_jwks_endpoint()
    return SyntheticSignedAgentIdentityProvider(
        jwks_sources={jwks.issuer: jwks.fetch_jwks},
        revocation_adapter=get_identity_revocation_adapter(),
    )


@lru_cache
def get_oidc_approver_verifier() -> OidcHumanApproverVerifier:
    jwks = get_mock_oidc_jwks_endpoint()
    return OidcHumanApproverVerifier(
        jwks_sources={jwks.issuer: jwks.fetch_jwks},
        pg_pool=_shared_defense_pg_pool(),
    )


@lru_cache
def get_shadow_evaluation_harness() -> ShadowEvaluationHarness:
    return ShadowEvaluationHarness(
        _default_defense_coordinator(),
        pg_pool=_shared_defense_pg_pool(),
    )


@lru_cache
def get_runtime_swarm_defense_registry() -> RuntimeSwarmDefenseRegistry:
    return RuntimeSwarmDefenseRegistry(pg_pool=_shared_defense_pg_pool())


def check_postgres() -> bool:
    import psycopg

    settings = get_settings()
    with psycopg.connect(settings.postgres_dsn, connect_timeout=3) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            return cur.fetchone() == (1,)


def check_neo4j() -> bool:
    from neo4j import GraphDatabase

    settings = get_settings()
    driver = GraphDatabase.driver(
        settings.neo4j_uri,
        auth=(settings.neo4j_user, settings.neo4j_password),
    )
    try:
        driver.verify_connectivity()
        with driver.session() as session:
            return session.run("RETURN 1 AS ok").single()["ok"] == 1
    finally:
        driver.close()
