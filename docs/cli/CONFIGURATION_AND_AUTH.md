# ABBX CLI — Configuration & Authentication Guide

## 1. Platform-Appropriate Configuration Directories

`abbx` never requires root permissions and stores non-secret preferences in standard user directories:

| Operating System | Default Configuration Path | Override Precedence |
| :--- | :--- | :--- |
| **Linux / WSL** | `$XDG_CONFIG_HOME/abbx/config.toml` or `~/.config/abbx/config.toml` | `--config` > `ABBX_CONFIG_PATH` > `ABBX_CONFIG_DIR` |
| **macOS** | `~/Library/Application Support/abbx/config.toml` | `--config` > `ABBX_CONFIG_PATH` > `XDG_CONFIG_HOME` |
| **Windows PowerShell** | `%APPDATA%\abbx\config.toml` | `--config` > `ABBX_CONFIG_PATH` > `ABBX_CONFIG_DIR` |

Generate a default configuration file with:
```bash
abbx init
abbx config show
```

### Supported `config.toml` Keys (`[abbx]` table)

```toml
[abbx]
base_url = "http://127.0.0.1:3000"
timeout_seconds = 10.0
poll_interval_seconds = 3.0
max_discovered_runs = 10
# Optional defaults:
# ca_bundle = "/path/to/ca.pem"
# default_run_id = "run_swarm_demo_001"
# default_resource_id = "ledger_entry_4410"
```

> **Security Rule:** Storing any key containing `token`, `secret`, `password`, `jwt`, or `api_key` inside `config.toml` is **blocked at startup** (`secret_in_config_forbidden`).

---

## 2. Environment Variable Overrides

| Variable | Description |
| :--- | :--- |
| `ABBX_BASE_URL` | Gateway URL (`http://127.0.0.1:3000` locally; `https://<host>` for remote gateways). |
| `ABBX_TIMEOUT_SECONDS` | Request timeout (`1.0`–`60.0`). |
| `ABBX_POLL_INTERVAL_SECONDS` | Default watch polling interval (`2.0`–`300.0`). |
| `ABBX_MAX_DISCOVERED_RUNS` | Max runs queried when `--run-id` is omitted (`1`–`50`). |
| `ABBX_CA_BUNDLE` | Custom PEM CA certificate file for internal CA-signed TLS gateways. |
| `ABBX_OPERATOR_TOKEN` | Dedicated least-privilege read-only Operator API v1 token (`X-ABBX-Operator-Token`). |
| `ABBX_BEARER_TOKEN` | Operator ingress Bearer token (`Authorization: Bearer ...`). |
| `ABBX_CF_ACCESS_JWT` | Cloudflare Access application token (`Cf-Access-Jwt-Assertion: ...`). |

---

## 3. Authentication Modes

### Mode A — Local Self-Hosted Deployment (`http://127.0.0.1:3000` or `http://127.0.0.1:8000`)
On a local `v1.1.0` `docker-compose.yml` stack bound to `127.0.0.1`, `/operator/v1/*` requires the dedicated read-only operator token (`ABB_OPERATOR_READ_TOKEN`, defaulting to `operator_dev_readonly` on loopback development only):
```bash
export ABBX_OPERATOR_TOKEN="operator_dev_readonly"
abbx status
```
(`operator_dev_*` tokens are automatically rejected by `abbx` for any non-loopback host, and rejected by the backend whenever `APP_ENV=production`.)

### Mode B — SSH Local Port-Forward to a Private Staging Host
Forward remote loopback ingress (`127.0.0.1:8443`) to local `127.0.0.1:18443`, supply your CA bundle and operator Bearer token via environment variables:
```bash
export ABBX_BASE_URL="https://127.0.0.1:18443"
export ABBX_CA_BUNDLE="/path/to/ca.pem"
export ABBX_BEARER_TOKEN="<your-operator-bearer-token>"
abbx status --no-probe-local-services
```

### Mode C — Remote HTTPS Gateway Behind Cloudflare Access / Ingress Proxy
- `ABBX_BASE_URL` **must** use `https://` with valid TLS verification.
- Supply a valid `ABBX_CF_ACCESS_JWT` (obtained via `cloudflared access token -app=https://<gateway>`) or authorized `ABBX_BEARER_TOKEN`.
- **Never** pass credentials as command-line arguments (no `--token` flag exists, preventing shell-history and `ps` exposure).
- Optional OS keyring lookup (`keyring` service name `abbx-cli`, keys `bearer_token` / `cf_access_jwt`) is automatically used when the Python `keyring` package is installed in the same environment and env vars are unset.
- **Forbidden Credentials:** Internal microservice tokens (`service_dev_*`, `collector_dev`, `demo_reset_*`) are explicitly rejected (`forbidden_internal_service_credential`).
