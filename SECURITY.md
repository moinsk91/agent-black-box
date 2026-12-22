# Security Policy — Agent Black Box (ABBX AI)

## Supported Scope & Release Boundaries

Agent Black Box (ABBX AI) (`v1.0.0` stable; `v1.7.1` / `v2.0.0-rc1` evaluation candidate) is an open-source, **self-hosted security forensics, causal observability, and cooperative MCP runtime defense evaluation platform** for AI agent systems.

- **Open-Source Evaluation Software vs. Production Guarantees:** Internal automated tests and AI-assisted source reviews do **not** replace an independent external security assessment (`Gate G13`), enterprise compliance certification, or guaranteed attack prevention.
- **Observation-Only Default (`OBSERVE`):** Default operation is strictly observation-only (`ABB_CONTAINMENT_DEFAULT_MODE=observe`, `ABB_RUNTIME_DEFENSE_DEFAULT_MODE=observe`). `SHADOW` mode records non-interfering counterfactual simulations without blocking downstream tools.
- **Configuration-Guarded Production Lock (Not Artifact-Excluded):** Production autonomous enforcement and synthetic active containment are permanently locked across `APP_ENV`, `ABB_DEPLOYMENT_PROFILE` (including `prod-*`, `production-*`, `hosted-prod-*`, `live-*` variants), and `ABB_PRODUCTION_LOCK_SEAL` with **no unlock flag**. Honest boundary classification: synthetic active enforcement modules and `/admin/defense/v1/*` routes ship inside the shared container image (`artifact_level_code_exclusion=False`) and are blocked by startup/runtime configuration guards (`configuration_guarded=True`). Configuration guards are not an immutable binary boundary against a host root or container administrator who modifies process environment variables, source code, or container images; production deployments should enforce read-only orchestrator specs and `ABB_PRODUCTION_LOCK_SEAL=locked`.
- **Single-Primary Restart Recovery vs. Multi-Node Database HA:** Validated failover covers stateless multi-replica reconnection, single-primary PostgreSQL 16 restart recovery (`OUTCOME_UNKNOWN` journal reconciliation with zero automatic destructive retries), and disposable small-dataset `pg_dump`/`pg_restore` + `neo4j-admin` offline dump/load. Multi-node PostgreSQL streaming standby promotion, enterprise-scale DR sizing, and Neo4j Enterprise causal clustering are **not** implemented or claimed.
- **Local-Only Default Bindings:** All services in `docker-compose.yml` bind exclusively to `127.0.0.1` by default.

## Reporting a Vulnerability

If you discover a security vulnerability in Agent Black Box:

1. **Do not open a public GitHub issue.**
2. Report the issue privately via GitHub Security Advisories: `https://github.com/moinsk91/agent-black-box/security/advisories/new`.
3. Include affected component/file paths, reproduction steps, and impact assessment.

## Mandatory Security Boundaries & Known Limitations

- **Isolated Per-Tenant Topology Required (`Shared Multi-Tenant = NO-GO`):** While runtime defense tables carry `tenant_id`, the legacy Neo4j causal graph (`CREATE CONSTRAINT abb_entity_key ... FOR (n:Entity) REQUIRE n.entity_key IS UNIQUE`) and SQLite detection/incident stores are single-tenant per database. `TenantTopologyIsolationGuard` explicitly rejects `ABB_DEPLOYMENT_TOPOLOGY=shared_multi_tenant` (`HTTP 503`) and cross-tenant query parameters (`HTTP 403`). Deploy isolated per-tenant stacks.
- **Cooperative MCP Integration Boundary:** `GenericMcpSecurityGateway` and the Python/TypeScript SDKs protect **only** explicitly integrated cooperative MCP servers and tools where direct backend network bypass is restricted. Unmanaged agents and unintegrated third-party tools are outside the enforcement boundary.
- **Authorization Linearization & In-Flight Operations:** Authority grant revocation and execution lease consumption linearize at `atomic_lease_consumption_and_journal_start_tx`. Operations already executing downstream when a grant is revoked cannot be retroactively prevented.
- **Forensic Evidence & Signed Checkpoints:** Hash-chained containment ledgers and HMAC-signed checkpoints detect post-recording tampering assuming the signing key (`SecretKeyRotationManager`) remains uncompromised outside the database. Checksums and HMAC checkpoints do **not** constitute legal chain-of-custody certification.
- **Enterprise Identity Adapters:** Microsoft Entra ID, Okta, and Cloudflare Access containment adapters are validated against local contract mocks only (`externally_validated = False`). Token propagation delays (e.g., non-CAE JWT expiry windows) remain governed by upstream IdP semantics.
- **Ingress Authentication & TLS Required Before Remote Exposure:** Never expose port `3000` or internal service ports (`8000`, `8400`–`8900`, `5432`, `7687`) directly to untrusted networks. Place the stack behind TLS and verified edge authentication (e.g., `packages/cloudflare_access.py` RS256 JWKS verification).
