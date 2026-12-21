# ABBX CLI — Security Model & Troubleshooting Guide

## 1. CLI Security Model

1. **Read-Only by Design:** `abbx` issues `GET` requests only. It contains no commands to delete events, mutate incidents, reset databases, or weaken containment settings.
2. **Transport Security & Fail-Closed Redirects:**
   - Plaintext `http://` is permitted **only** for loopback addresses (`127.0.0.1`, `localhost`, `::1`). Non-loopback `http://` URLs are rejected before any socket opens.
   - TLS certificate verification is always enabled for `https://` connections (`verify=True` or `--ca-bundle`).
   - HTTP redirects (`301/302/307/308`) are disabled (`follow_redirects=False`) so credentials are never forwarded across origins and unauthenticated SSO login redirects fail closed (`exit 3`).
3. **Zero Silent Synthetic Substitution:** If the dashboard returns offline demo fallback data (`source="demo"` or `dataState="demo_fixture"`), `abbx` aborts with `demo_fallback_rejected` (`exit 5`) rather than presenting synthetic fixtures as live telemetry.
4. **Credential Hygiene:**
   - No credential CLI flags (protects shell history and process tables).
   - Secrets inside `config.toml` are rejected at load time.
   - Privileged internal service tokens (`service_dev_*`) cannot be reused as CLI user credentials.
   - Unsigned identity headers (`Cf-Access-Authenticated-User-Email`) are never emitted.
   - Zero outbound telemetry, update checks, or analytics pings.
5. **Untrusted Terminal & Export Sanitization:**
   - Every string rendered to the terminal has ANSI CSI/OSC escape sequences and C0/C1 control characters stripped and Rich `[markup]` brackets escaped.
   - CSV outputs neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`).
   - Forensic exports block `..` path traversal, NUL bytes, symlinks, reserved Windows device names, and unexpected overwrites (unless `--overwrite`), apply `0700`/`0600` permissions on POSIX, and recursively redact sensitive keys.
   - Export manifests explicitly state that SHA-256 checksums verify file integrity at export time only and do **not** by themselves establish legal chain of custody.

---

## 2. Troubleshooting

| Error Code | Exit | Cause & Resolution |
| :--- | :---: | :--- |
| `connection_failed` / `request_timeout` | `5` | Local stack is stopped or still starting. Check `docker compose ps` and verify `http://127.0.0.1:3000` is up, or increase `--timeout`. |
| `demo_fallback_rejected` | `5` | `apps/dashboard` fell back to its offline demo fixture because upstream services (`api`, `graph-builder`, `detection-engine`, `incident-engine`) timed out or have not finished booting. Wait for Neo4j/API healthchecks (`abbx status`). |
| `authentication_required` (`401`) / `unexpected_redirect` (`302`) | `3` | Remote gateway requires authentication or redirected to Cloudflare Access login. Set `ABBX_BEARER_TOKEN` or `ABBX_CF_ACCESS_JWT` in your environment. |
| `insecure_remote_http_forbidden` | `2` | `base_url` uses `http://` on a non-loopback host. Switch to `https://` or use an SSH tunnel to `127.0.0.1`. |
| `secret_in_config_forbidden` | `2` | A secret/token key was placed inside `config.toml`. Remove it from `config.toml` and export `ABBX_BEARER_TOKEN` instead. |
| `incident_not_found` / `event_not_found` | `4` | Record does not exist, is a synthesized zero-incident placeholder, or belongs to an older run outside the 200-event discovery window (pass `--run-id <RUN_ID>`). |
| `export_already_exists` | `7` | Export folder already contains files. Specify a fresh `--output-dir` or pass `--overwrite`. |
