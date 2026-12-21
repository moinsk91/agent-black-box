# ABBX CLI — Quickstart & Synthetic Investigation Walkthrough

> **Important Scope Notice:**
> - **Local Self-Hosted vs. Hosted Beta:** By default, `abbx` connects to your local self-hosted Agent Black Box gateway at `http://127.0.0.1:3000`. Connecting to any remote ABBX AI hosted synthetic beta gateway requires HTTPS (`https://`), TLS verification, and explicit operator authorization (`ABBX_BEARER_TOKEN` or `ABBX_CF_ACCESS_JWT`).
> - **Observation-Only & Synthetic Data:** The walkthrough below uses **synthetic demonstration telemetry** (`Invoice 7281` and `run_swarm_demo_001`). Provisional findings (`PROVISIONAL_UNVERIFIED` / `PARTIAL`) are never treated as confirmed external attacks.

---

## 1. 60-Second Local Quickstart

1. Start your local Agent Black Box Docker Compose stack (`http://127.0.0.1:3000`) and seed the synthetic demo:
   ```bash
   cp .env.example .env
   docker compose up --build -d
   python3 scripts/day14_demo.py
   ```
2. Initialize your secret-free CLI config and check platform health:
   ```bash
   abbx init
   abbx config show
   abbx status
   abbx doctor
   ```

---

## 2. Step-by-Step Synthetic Incident Investigation

### Step 1 — Discover Observed Agent Runs
```bash
abbx runs list
```
Lists active runs discovered from the recent 200 canonical events in PostgreSQL (e.g., `run_swarm_demo_001`, `run_invoice_001`), along with event counts and targeted resources.

### Step 2 — Inspect Observed Agents & Detections
```bash
abbx agents list --run-id run_swarm_demo_001
abbx detections list --run-id run_swarm_demo_001
```
Each detection explicitly displays its verification tier:
- `PROVISIONAL_UNVERIFIED`: Derived from agent or OpenTelemetry spans without independent backend audit corroboration.
- `VERIFIED`: Backed by an independent system-of-record audit log (e.g., hash-chained accounting audit in `Invoice 7281`).

### Step 3 — Triage Correlated Incidents & Open Forensic Dossier
```bash
abbx incidents list
abbx investigate <INCIDENT_ID> --run-id run_swarm_demo_001
```
`abbx investigate` renders:
1. Incident summary (`severity`, `risk_score`, `causal_confidence`, `authority_mismatch`, `evidence_integrity`, observation-only containment status, and provisional disclosure banner).
2. Facts-only causal explanation steps.
3. Correlated detection rules (`ABB-001`..`ABB-004`).
4. Chronological event timeline with provenance and integrity badges.

### Step 4 — Trace the Causal Graph & Inspect Swarm Signals
```bash
abbx trace run_swarm_demo_001
abbx swarm inspect run_swarm_demo_001
```
`abbx swarm inspect` surfaces derived multi-agent coordination, target convergence, knowledge transfer, and policy-qualification signals, clearly labeled `DERIVED (ANALYTICAL)`.

### Step 5 — Live Bounded Polling (`watch`)
```bash
abbx events watch --run-id run_swarm_demo_001 --interval 3
abbx incidents watch --interval 5
```
Uses rate-bounded HTTP polling (`>= 2.0s`) with stable-ID deduplication (`event_id` / `incident_id`) and graceful `Ctrl+C` shutdown.

### Step 6 — Export a Forensic Evidence Bundle
```bash
abbx export incident <INCIDENT_ID> --run-id run_swarm_demo_001 --output-dir ./abbx-exports
```
Writes `incident.json`, `events.jsonl`, `events.csv`, `detections.jsonl`, `detections.csv`, `export-metadata.json`, and `MANIFEST.sha256` (with restrictive permissions and an explicit notice that SHA-256 checksums verify export integrity only and do not by themselves establish legal chain of custody).
