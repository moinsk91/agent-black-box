# ABBX CLI (`abbx-cli` v0.1.0)

**Cross-platform read-only security forensics, causal graph tracing, and multi-agent incident investigation CLI for Agent Black Box (ABBX AI).**

Licensed under the [Apache License 2.0](LICENSE).

## Quick Install (No `sudo` / No Root Required)

```bash
# Option 1: Isolated user CLI via pipx (recommended on Linux & macOS)
pipx install ./apps/cli

# Option 2: Isolated Python 3.11+ virtual environment (Linux, macOS, Windows PowerShell, WSL)
python3 -m venv .venv-abbx
source .venv-abbx/bin/activate   # Windows PowerShell: .\.venv-abbx\Scripts\Activate.ps1
pip install ./apps/cli

# Verify installation
abbx --help
python -m abbx_cli version
```

## Quick Start Against Local Self-Hosted Agent Black Box (`127.0.0.1:3000`)

```bash
abbx init
abbx config show
abbx status
abbx doctor
abbx runs list
abbx incidents list
abbx investigate <INCIDENT_ID>
abbx trace <RUN_ID>
abbx swarm inspect <RUN_ID>
abbx export incident <INCIDENT_ID> --output-dir ./abbx-exports
```

## Security & Scope Summary

- **Strictly Read-Only:** Performs `GET /api/dashboard` (and optional loopback `/health` checks) only. Contains zero delete, reset, or mutation operations.
- **No Silent Synthetic Fallback:** Rejects offline `demo_fixture` responses when live backend services fail.
- **Honest Evidence Tiers:** Preserves `VERIFIED`, `PARTIAL`, `UNVERIFIED`, `PROVISIONAL_UNVERIFIED`, and `DERIVED` labels without presenting provisional telemetry as confirmed attacks.
- **Safe Credential Handling:** Reads operator credentials strictly from `ABBX_BEARER_TOKEN` or `ABBX_CF_ACCESS_JWT` (or optional OS keyring)—never from CLI flags or `config.toml`—and refuses plaintext HTTP to remote hosts.

See [`../../docs/cli/`](../../docs/cli/) for full installation, authentication, command reference, security model, and synthetic walkthrough guides.
