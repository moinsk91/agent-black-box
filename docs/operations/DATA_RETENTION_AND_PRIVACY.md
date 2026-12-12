# Agent Black Box — Data Retention & Privacy Policy (Beta V1)

**Status:** Beta V1 Operational Baseline (Locked 2026-11-08)  
**Deployment Boundary:** Single-tenant local/self-hosted evaluation by default.

---

## 1. Privacy-by-Design & Data Minimization Principles

Agent Black Box is designed to investigate **causal security anomalies, authority mismatches, and multi-agent coordination** without acting as a surveillance tool or raw data lake.

1. **No Raw Prompts or Model Completions:**
   - Raw agent instructions, user prompts (`gen_ai.prompt`, `input.value`, `llm.input_messages`), and LLM responses (`gen_ai.completion`, `output.value`) are **strictly excluded** by schema design.
   - The canonical `SecurityEvent` schema records intent classes (`goal_id`, `goal_class`, `declared_action_class`) rather than full prompt text.
2. **Zero Storage of Raw Secrets or Credentials:**
   - Internal authentication and identity usage events require `raw_secret_present = False`.
   - The normalizer rejects any attribute matching credential patterns (`authorization`, `bearer`, `api_key`, `secret`, `password`, `token`, `cookie`, `private_key`).
   - Gitleaks configuration (`.gitleaks.toml`) actively flags token and credential patterns before staging.
3. **No Raw Tool Payloads or File Contents:**
   - When external inputs (e.g., invoices, PDFs, documents) are ingested, Agent Black Box records a 64-character SHA-256 hex digest (`content_hash`) and structural metadata (`input_source_type`, `trust_score`, `classification`).
   - Every canonical event sets `evidence.content_stored = False`.
4. **Honest Evidence Integrity Levels:**
   - Observed telemetry spans from agents are tagged `DIRECT` and `integrity="unverified"`.
   - Only independent backend audit records (such as signed accounting ledger logs) can produce `CORROBORATED` and `integrity="verified"` events.
   - The UI and engines never label unverified span observations as confirmed facts.

---

## 2. Local Storage Locations & Data Footprint

In local/self-hosted Beta V1, telemetry is stored entirely on the operator's host machine in the following stores:

| Component | Store Type | Data Stored | Default Location / Volume |
| :--- | :--- | :--- | :--- |
| **Collector** | SQLite (`collector.db`) | Durable write-ahead queue of incoming events/envelopes awaiting delivery. | Container volume / local spool directory (`telemetry_spool` table). Flushed upon forwarder delivery. |
| **API / Event Store** | PostgreSQL | Normalized canonical `SecurityEvent` v0.1 records, run timestamps, actor IDs, evidence metadata. | `postgres_data` Docker volume (`security_events` table). |
| **Graph Builder** | Neo4j | Causal and authority graph projections (nodes: `Task`, `Agent`, `Tool`, `Identity`, `Resource`; edges: `CONSUMED_BY`, `DELEGATED`, `INVOKED`, etc.). | `neo4j_data` Docker volume. |
| **Engines** | In-Memory / Ephemeral | Detection rule matches, incident explanations, and swarm qualification assessments are computed on-demand from the stores. | Ephemeral RAM; cached per run query. |

---

## 3. Data Retention & Deletion Procedures

Beta V1 operates under local operator control. To retain or purge telemetry data:

### Purging a Single Run from Local Stores
To purge events associated with a specific test run (e.g., `run_test_001`):
```sql
-- Connect to local PostgreSQL (via docker exec or psql):
DELETE FROM security_events WHERE run_id = 'run_test_001';
```

In Neo4j:
```cypher
// Connect to Neo4j Browser (http://localhost:7474):
MATCH (n {run_id: 'run_test_001'}) DETACH DELETE n;
```

### Complete Local Data Reset
To completely erase all local event history and start fresh:
```powershell
# Stop containers and remove persistent database volumes
docker compose down -v
```
*(Warning: this permanently deletes local PostgreSQL and Neo4j volume data. Do not run on databases you wish to keep.)*

---

## 4. Log Sharing & Sanitization for Issue Intake

When participating in the invited closed beta, testers submitting bug reports or feedback must observe these rules:
1. **Never send database dumps or raw volume files.**
2. Run `python scripts/preflight_config.py` to confirm no secrets are exposed in configuration.
3. Review terminal logs before pasting: ensure any hostnames, internal IP addresses, or custom run IDs are sanitized or replaced with placeholders.
4. Issue reports should contain only structural descriptions, error stack traces, and anonymized timeline steps.
