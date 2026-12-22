"use client";

import React from "react";

export interface SwarmDefenseViewProps {
  tenantId?: string;
  affectedAgents?: string[];
  unaffectedControlAgents?: string[];
  containmentState?: string;
  policyVersion?: string;
  evidenceConfidence?: string;
}

/**
 * ABBX AI v1.5.0 Swarm Defense View (Batch 28).
 * Read-only posture console distinguishing requested vs confirmed isolation,
 * affected vs unaffected control agents, partial/OUTCOME_UNKNOWN states,
 * and keeping production mutation controls permanently disabled.
 */
export function SwarmDefenseConsole({
  tenantId = "tenant_dev",
  affectedAgents = [],
  unaffectedControlAgents = [],
  containmentState = "OBSERVE",
  policyVersion = "1.5.0",
  evidenceConfidence = "VERIFIED",
}: SwarmDefenseViewProps) {
  return (
    <section
      aria-label="Swarm Defense Console"
      className="rounded-lg border border-slate-700 bg-slate-900/80 p-4 text-slate-100"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div>
          <h2 className="text-base font-semibold tracking-tight">
            Swarm Defense &amp; Dynamic Authority Intelligence (v1.5.0)
          </h2>
          <p className="text-xs text-slate-400">
            Tenant: <span className="font-mono">{tenantId}</span> · Policy:{" "}
            <span className="font-mono">{policyVersion}</span> · Evidence:{" "}
            <span className="font-mono">{evidenceConfidence}</span>
          </p>
        </div>
        <span className="rounded bg-amber-900/60 px-2 py-1 text-xs font-medium text-amber-200">
          OBSERVE Default · Production Autonomous Mutations Locked
        </span>
      </div>

      <div className="mt-3 grid grid-cols-1 gap-3 md:grid-cols-3">
        <div className="rounded border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-xs uppercase text-slate-400">Containment State Machine</div>
          <div className="mt-1 font-mono text-sm text-emerald-300">{containmentState}</div>
          <p className="mt-1 text-xs text-slate-400">
            Separates REQUESTED, ACKNOWLEDGED, VERIFICATION_PENDING, CONFIRMED, PARTIAL, and OUTCOME_UNKNOWN.
          </p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-xs uppercase text-slate-400">Affected vs. Control Agents</div>
          <div className="mt-1 text-xs">
            Targeted: <span className="font-mono text-rose-300">{affectedAgents.length}</span> ·
            Unaffected Controls:{" "}
            <span className="font-mono text-emerald-300">{unaffectedControlAgents.length}</span>
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Smallest-effective-scope planner preserves excluded control workloads.
          </p>
        </div>
        <div className="rounded border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-xs uppercase text-slate-400">Recovery &amp; Evidence Integrity</div>
          <div className="mt-1 text-xs text-slate-200">
            Hash-chained forensic containment ledger · Authority revalidation required
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Revoked credentials are never auto-restored; interrupted destructive actions are never replayed.
          </p>
        </div>
      </div>
    </section>
  );
}

export default SwarmDefenseConsole;
