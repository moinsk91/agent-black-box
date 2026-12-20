# Contributing to Agent Black Box (ABBX AI)

Thank you for your interest in contributing to **Agent Black Box (ABBX AI)**!

Please use the repository's [issue templates](.github/ISSUE_TEMPLATE/) for bug reports and feature requests, and follow the [pull request template](.github/PULL_REQUEST_TEMPLATE.md) when opening PRs. Every pull request is automatically checked by GitHub Actions CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).

## License

Agent Black Box is licensed under the **Apache License, Version 2.0**. By submitting a pull request or contribution, you agree that your contribution is licensed under the Apache License 2.0 (see [LICENSE](LICENSE)).

## Development Workflow

1. Fork the repository and create a topic branch from `main`.
2. Copy `.env.example` to `.env` for local development. **Never commit `.env`, API keys, certificates, or local database files.**
3. Keep changes focused, preserve the canonical `SecurityEvent` schema and causal graph provenance guarantees, and add or update unit tests alongside code changes.
4. Run secret scanning and targeted tests before opening a pull request:
   ```bash
   pytest -q
   gitleaks dir . --config .gitleaks.toml --redact
   ```
5. For dashboard changes (`apps/dashboard`), verify TypeScript compilation and fixture checks:
   ```bash
   npm --prefix apps/dashboard ci
   npm --prefix apps/dashboard run verify:fixture
   npx --prefix apps/dashboard tsc --noEmit
   ```

## Security and Evidence Integrity Principles

- **Fail closed on authentication:** Never weaken internal service-token, collector-token, or ingress authentication checks.
- **Observation-only default:** Keep automatic destructive blocking disabled by default unless explicitly opt-in and tested.
- **Honest evidence tiers:** Preserve the distinction between `DIRECT` (directly observed telemetry, `PROVISIONAL_UNVERIFIED`) and `CORROBORATED` (independently verified backend/audit evidence). Never fabricate or upgrade evidence integrity claims.
- **No raw prompt/secret persistence:** Sanitize OpenTelemetry/OpenInference attributes before spooling and reject raw prompt/secret smuggling.

## Reporting Security Issues

Do **not** open public GitHub issues for security vulnerabilities. Please follow [SECURITY.md](SECURITY.md).
