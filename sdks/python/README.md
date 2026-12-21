# ABBX Runtime Defense Python SDK (`abbx-runtime-defense` v0.1.0)

Cooperative MCP runtime security, pre-execution shadow policy evaluation, and controlled synthetic enforcement SDK for **Agent Black Box (ABBX AI)**.

- **License:** Apache-2.0 (`LICENSE`, `NOTICE`)
- **Contract Version:** `v1.3` (interoperable with `@abbxai/runtime-defense` TypeScript SDK)
- **Default Mode:** `OBSERVE` (production active enforcement remains intentionally locked)

## Local Installation (No PyPI Publication)

```bash
python -m pip install ./sdks/python
```

## Capabilities

- Trusted transport & service-token configuration (`SdkDefenseConfig`, rejecting plaintext remote HTTP by default)
- Deterministic canonical SHA-256 payload & JSON Schema fingerprinting (`compute_action_fingerprint_sha256`, `compute_schema_sha256`)
- Cross-language `v1.3` contract validation (`validate_contract_payload`)
- Synchronous (`RuntimeDefenseClient`) and Asynchronous (`AsyncRuntimeDefenseClient`) integration with bounded retries and timeouts
- Cooperative MCP tool wrapping (`ProtectedMcpToolAdapter`) with single-use execution lease consumption and crash-consistent outcome recording (`CONFIRMED`, `FAILED`, `OUTCOME_UNKNOWN`)
