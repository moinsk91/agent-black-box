# Agent Black Box — Gitleaks Secret-Scanning Guardrail

**Current Operational Status (Updated 2026-11-12 at HEAD `fad576c`):**  
- **Configuration file (`.gitleaks.toml`):** Active in repository root.  
- **Standalone scanner binary (`tools/gitleaks.exe`):** Installed locally (`v8.24.0`, SHA-256 `dab91070b01feec49bd157375085c93a16fe85e13b3bff6916aaaa0a3b3b5fac`, git-ignored under `tools/`).  
- **Latest verified full-history & directory scan results:**
  - **Guardrail Git History Scan (`25` commits, `4.62 MB`):** `0` leaks found.
  - **Guardrail Working Directory Scan (`4.31 MB`):** `0` leaks found.
  - **Allowlist-Free Default-Rules History Scan (`25` commits, `4.62 MB`):** `60` `generic-api-key` findings in root commit `7b3b502`, **100% confirmed as Go module SHA-256 checksum lines (`h1:<base64>`)** in 3 historical lockfiles under `infrastructure/grafana/p8-source-remediation/` (`0` findings in commits `3979ac1`..`fad576c`).

---

## 1. Purpose and Scope

In accordance with the **Beta V1 Locked Blueprint (`ABB-BETA-V1-LOCK-2026-11-08`)**, Gitleaks is used as a mandatory pre-commit and pre-push guardrail to prevent accidental commits of:
- Internal service tokens (`X-AgentBB-Service-Token`, `X-AgentBB-Collector-Token`, `ABB_*_TOKEN`)
- Embedded PostgreSQL or Neo4j credentials in connection URIs
- Hardcoded `Authorization: Bearer ...` headers or API keys in agent telemetry fixtures
- Private keys, TLS certificates, or `.env` files

---

## 2. License and Version Verification Status

- **Upstream Project:** `gitleaks/gitleaks`
- **License:** MIT License (permissive; local binary in `tools/` is excluded from git and release archives by `.gitignore` and `scripts/build_beta_v1_package.py`).
- **Verified Binary:** `v8.24.0` (`windows_x64`), SHA-256 `dab91070b01feec49bd157375085c93a16fe85e13b3bff6916aaaa0a3b3b5fac`.

---

## 3. Safe Local Usage Commands (Windows PowerShell)

> **Security Rule:** Always pass `--redact` when running Gitleaks so that any matched secret value is masked in terminal output and logs. Never paste unredacted scan output into chat or issue trackers.
>
> **Windows Git `textconv` Requirement (`--no-textconv`):** On Windows, Git for Windows configures `diff.astextplain.textconv=astextplain` (an MSYS shell script) for `.pdf` files such as `apps/demo-finance/fixtures/invoice_review_external.pdf`. In restricted Windows job/sandbox environments, spawning MSYS `sh.exe` during `git log -p` fails with `NtCreateDirectoryObject ... 0xC0000022` and causes a partial history scan (~541 KB). Always pass `--log-opts="--all --no-textconv"` so `gitleaks git` scans 100% of all commits (`4.62 MB+`).

### Scan Staged Changes Before Every Commit
```powershell
.\tools\gitleaks.exe protect --staged --config .gitleaks.toml --redact --verbose
```

### Scan Working Tree (Without Git History)
```powershell
.\tools\gitleaks.exe dir . --config .gitleaks.toml --redact
```

### Scan Full Local Git Commit History (All Refs, Complete Scan)
```powershell
.\tools\gitleaks.exe git --config .gitleaks.toml --redact --log-opts="--all --no-textconv"
```

---

## 4. Classification of the 60 `go.sum` Findings (Default Rules Without `.gitleaks.toml` Allowlist)

When scanning the repository or an extracted clean-source archive using Gitleaks' built-in default rules **without** `.gitleaks.toml`'s path allowlist, Gitleaks reports **60 findings** under rule `generic-api-key`:
- `23` findings in `infrastructure/grafana/p8-source-remediation/go.sum.grafana-v12.4.11-tempo-v2.10.8`
- `23` findings in `infrastructure/grafana/p8-source-remediation/newdeps-20261001/go.sum.grafana-v12.4.11-security-aligned`
- `14` findings in `infrastructure/grafana/p8-source-remediation/newdeps-20261001/go.work.sum.grafana-v12.4.11-security-aligned`

Every single one of these 60 lines is a standard public Go module cryptographic checksum (`<module> <version> h1:<base64-sha256>`). None are credentials, API keys, or tokens. Do not claim a default-rules directory scan of the frozen Pilot RC1 archive returns "0 findings" without noting that `.gitleaks.toml` allowlists `^infrastructure/grafana/p8-source-remediation/`.

---

## 5. Optional Local Pre-Commit Hook Template (Not Installed by Default)

```sh
#!/bin/sh
# Optional local pre-commit hook (.git/hooks/pre-commit)
if [ -x "./tools/gitleaks.exe" ]; then
  ./tools/gitleaks.exe protect --staged --config .gitleaks.toml --redact
elif command -v gitleaks >/dev/null 2>&1; then
  gitleaks protect --staged --config .gitleaks.toml --redact
else
  echo "[agent-black-box] ERROR: gitleaks binary not found. Commit aborted."
  exit 1
fi
```
