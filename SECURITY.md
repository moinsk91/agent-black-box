# Security Policy — Agent Black Box (ABBX AI)

## Supported Scope & Release Boundaries

Agent Black Box (ABBX AI) `v1.0.0` is an open-source, **self-hosted, local-first security forensics and causal observability platform** for autonomous AI agents.

- **Stable Open-Source Release vs. Production Guarantees:** `v1.0.0` is a stable open-source software release. It does **not** claim enterprise security certification, guaranteed threat prevention, or autonomous containment.
- **Observation-Only Default:** Automatic containment/blocking is disabled by default (`ABB_CONTAINMENT_DEFAULT_MODE=observe`, `MCP_CONTAINMENT_MODE=disabled`).
- **Local-Only Default Bindings:** All services in `docker-compose.yml` bind exclusively to `127.0.0.1` by default.

## Reporting a Vulnerability

If you discover a security vulnerability in Agent Black Box:

1. **Do not open a public GitHub issue.**
2. Report the issue privately via GitHub Security Advisories on `https://github.com/moinsk91/agent-black-box/security/advisories/new`.
3. Include a clear description, affected component/file paths, reproduction steps, and impact assessment.

We will acknowledge receipt and coordinate remediation and disclosure.

## Built-In Security Boundaries & Limitations

- **Single-Tenant by Design (Current Release):** `run_id` and `resource_id` queries are not isolated across multiple untrusted tenants. Do not expose a single instance to multiple untrusted organizations without adding an authenticated multi-tenant isolation layer.
- **Ingress Authentication Required Before Network Exposure:** `apps/dashboard` has no built-in user login UI. Do not bind port `3000` to `0.0.0.0` or the public internet. Use the fail-closed reverse-proxy overlay (`docker-compose.production.yml` + `infrastructure/ingress/nginx.conf`, which defaults to `return 401;`) behind an authenticated identity proxy (e.g., OIDC / Cloudflare Access JWT verification via `packages/cloudflare_access.py`).
- **Internal Service Tokens:** Service-to-service APIs require `X-AgentBB-Service-Token`, and collector ingestion requires `X-AgentBB-Collector-Token`. Always replace development placeholders in `.env` with unique random 32+ byte tokens before any shared deployment (`python3 scripts/generate_local_secrets.py`).
- **Observation-Only Default:** Automatic containment/blocking is disabled by default (`ABB_CONTAINMENT_DEFAULT_MODE=observe`, `MCP_CONTAINMENT_MODE=disabled`).
- **Secret Scanning:** A repository `.gitleaks.toml` guardrail is included; run `gitleaks dir . --config .gitleaks.toml --redact` in CI and local workflows.
