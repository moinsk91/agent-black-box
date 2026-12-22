"use client";

import React from "react";

export interface SwarmDefenseViewProps {
  tenantId?: string;
  affectedAgents?: string[];
  unaffectedControlAgents?: string[];
  containmentState?: string;
  policyVersion?: string;
  evidenceConfidence?: string;
  degradedModeReason?: string | null;
  unknownOutcomesCount?: number;
  outboxUndispatchedCount?: number;
}

/**
 * ABBX AI v1.6.0 Swarm Defense & Operational Hardening View (Batch 30).
 * Read-only posture console distinguishing requested vs confirmed isolation,
 * degraded-state visibility, OUTCOME_UNKNOWN operator reconciliation queue,
 * and keeping production mutation controls permanently disabled.
 */
export function SwarmDefenseConsole({
  tenantId = "tenant_dev",
  affectedAgents = [],
  unaffectedControlAgents = [],
  containmentState = "OBSERVE",
  policyVersion = "1.6.0",
  evidenceConfidence = "VERIFIED",
  degradedModeReason = null,
  unknownOutcomesCount = 0,
  outboxUndispatchedCount = 0,
}: SwarmDefenseViewProps) {
  return (
    <section
      aria-label="Swarm Defense & Operational Hardening Console"
      className="rounded-lg border border-slate-700 bg-slate-900/80 p-4 text-slate-100"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div>
          <h2 className="text-base font-semibold tracking-tight">
            Swarm Defense &amp; Production Hardening Telemetry (v1.6.0)
          </h2>
          <p className="text-xs text-slate-400">
            Tenant: <span className="font-mono">{tenantId}</span> · Policy:{" "}
            <span className="font-mono">{policyVersion}</span> · Evidence:{" "}
            <span className="font-mono">{evidenceConfidence}</span>
          </p>
        </div>
        <span className="rounded bg-amber-900/60 px-2 py-1 text-xs font-medium text-amber-200">
          OBSERVE Default · Multi-Signal Production Lock Active
        </span>
      </div>

      {degradedModeReason ? (
        <div
          role="alert"
          className="mt-3 rounded border border-rose-700 bg-rose-950/60 p-2.5 text-xs text-rose-200"
        >
          Degraded Telemetry Notice: {degradedModeReason} (SHADOW mode remains non-interfering; no fabricated healthy state).
        </div>
      ) : null}

      <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-4">
        <div className="rounded border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-xs uppercase text-slate-400">Containment State</div>
          <div className="mt-1 font-mono text-sm text-emerald-300">{containmentState}</div>
          <p className="mt-1 text-xs text-slate-400">
            Separates DB record from gateway enforcement and container verification.
          </p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-xs uppercase text-slate-400">Affected vs. Controls</div>
          <div className="mt-1 text-xs">
            Targeted: <span className="font-mono text-rose-300">{affectedAgents.length}</span> ·
            Controls: <span className="font-mono text-emerald-300">{unaffectedControlAgents.length}</span>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Smallest-effective-scope planner preserves control workloads.
          </p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-xs uppercase text-slate-400">Ambiguous Outcomes &amp; Outbox</div>
          <div className="mt-1 text-xs">
            OUTCOME_UNKNOWN: <span className="font-mono text-amber-300">{unknownOutcomesCount}</span> ·
            Outbox Pending: <span className="font-mono">{outboxUndispatchedCount}</span>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Never auto-retries interrupted destructive actions.
          </p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-xs uppercase text-slate-400">Signed Evidence Checkpoints</div>
          <div className="mt-1 text-xs text-slate-200">
            Truncation &amp; chain-replacement verification active
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Not legal chain-of-custody certification.
          </p>
        </div>
      </div>
    </section>
  );
}

export default SwarmDefenseConsole;
