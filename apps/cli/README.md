# ABBX CLI (`abbx-cli` v0.2.0)

**Cross-platform read-only security forensics, causal graph tracing, evidence provenance, and multi-agent incident investigation CLI for Agent Black Box (ABBX AI).**

Licensed under the [Apache License 2.0](LICENSE).

## Quick Install (No `sudo` / No Root Required)

```bash
# Option 1: Auditable Linux & WSL local installer (prefers pipx, falls back to isolated user venv)
./scripts/install-cli.sh

# Option 2: Isolated user CLI via pipx (Linux & macOS)
pipx install ./apps/cli

# Option 3: Isolated Python 3.11+ virtual environment (Linux, macOS, Windows PowerShell, WSL)
python3 -m venv .venv-abbx
source .venv-abbx/bin/activate   # Windows PowerShell: .\.venv-abbx\Scripts\Activate.ps1
pip install ./apps/cli

# Verify installation
abbx --help
python -m abbx_cli version
```

## Quick Start Against Local Self-Hosted Agent Black Box (`127.0.0.1:3000`)

```bash
export ABBX_OPERATOR_TOKEN=operator_dev_readonly

abbx init
abbx config show
abbx status
abbx doctor
abbx runs list --all-pages
abbx incidents list
abbx investigate <INCIDENT_ID>
abbx trace <RUN_ID>
abbx swarm inspect <RUN_ID>
abbx provenance inspect <RUN_ID>
abbx export incident <INCIDENT_ID> --output-dir ./abbx-exports
```

## Security & Scope Summary

- **Dedicated Operator API v1 + Backward Compatibility:** Automatically discovers `/operator/v1/capabilities` on `v1.1.0` gateways (supporting full cursor-paginated historical queries without the legacy 200-event cap) and falls back cleanly to `GET /api/dashboard` when connected to a `v1.0.0` gateway.
- **Strictly Read-Only:** Performs `GET` requests only. Contains zero delete, reset, or mutation operations.
- **No Silent Synthetic Fallback:** Rejects offline `demo_fixture` responses when live backend services fail.
- **Honest Evidence Tiers:** Preserves `VERIFIED`, `PARTIAL`, `UNVERIFIED`, `PROVISIONAL_UNVERIFIED`, and `DERIVED` labels without presenting provisional telemetry as confirmed attacks.
- **Safe Credential Handling:** Reads operator credentials strictly from `ABBX_OPERATOR_TOKEN`, `ABBX_BEARER_TOKEN`, or `ABBX_CF_ACCESS_JWT` (or optional OS keyring)—never from CLI flags or `config.toml`—rejects internal `service_dev_*` tokens, rejects local `operator_dev_*` tokens on remote hosts, and refuses plaintext HTTP to remote hosts.

See [`../../docs/cli/`](../../docs/cli/) for full installation, authentication, command reference, security model, and synthetic walkthrough guides.
