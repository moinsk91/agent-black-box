"use client";

import { useEffect, useState } from "react";
import type {
  RuntimeDefenseApprovalItem,
  RuntimeDefenseDecisionItem,
} from "@/lib/types";

type Props = {
  approvals: RuntimeDefenseApprovalItem[];
  decisions: RuntimeDefenseDecisionItem[];
  syntheticEnvironmentEnabled: boolean;
  onDecisionRecorded?: () => void;
};

export default function SyntheticApprovalConsole({
  approvals,
  decisions,
  syntheticEnvironmentEnabled,
  onDecisionRecorded,
}: Props) {
  const [productionLocked, setProductionLocked] = useState<boolean>(true);
  const [controlsEnabled, setControlsEnabled] = useState<boolean>(false);
  const [csrfToken, setCsrfToken] = useState<string>("");
  const [selectedApprovalId, setSelectedApprovalId] = useState<string>("");
  const [oidcJwt, setOidcJwt] = useState<string>("");
  const [reason, setReason] = useState<string>("");
  const [confirmedChecked, setConfirmedChecked] = useState<boolean>(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState<boolean>(false);

  useEffect(() => {
    let active = true;
    fetch("/api/defense/approvals", { method: "GET", cache: "no-store" })
      .then((r) => r.json())
      .then((payload: Record<string, unknown>) => {
        if (!active) return;
        setProductionLocked(Boolean(payload.productionLocked));
        setControlsEnabled(Boolean(payload.controlsEnabled));
        setCsrfToken(String(payload.csrfToken ?? ""));
      })
      .catch(() => {
        if (!active) return;
        setProductionLocked(true);
        setControlsEnabled(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const pendingApprovals = approvals.filter((a) => a.status === "PENDING");
  const v140PostureLegend = [
    "Simulated",
    "Synthetic Enforcement",
    "Mock Provider Acknowledgment",
    "Confirmed Disposable Container Isolation",
    "Confirmed Disposable Network Isolation",
    "Partial Containment",
    "Advisory Only",
    "Outcome Unknown",
  ];
  void v140PostureLegend;
  const historicalApprovals = approvals.filter((a) => a.status !== "PENDING");
  const activeApproval =
    pendingApprovals.find((a) => a.approval_id === selectedApprovalId) ??
    pendingApprovals[0] ??
    null;
  const correlatedDecision = activeApproval
    ? decisions.find((d) => d.decision_id === activeApproval.decision_id)
    : undefined;
  const effectiveFingerprint =
    activeApproval?.action_fingerprint_sha256 ??
    correlatedDecision?.action_fingerprint_sha256 ??
    "unavailable";

  async function submitDecision(verdict: "APPROVED" | "REJECTED" | "CANCELLED") {
    if (!activeApproval || productionLocked || !controlsEnabled) return;
    if (!confirmedChecked || !oidcJwt.trim() || reason.trim().length < 3) {
      setFeedback("Explicit action-fingerprint confirmation, OIDC RS256 Bearer JWT, and reason are required.");
      return;
    }
    setSubmitting(true);
    setFeedback(null);
    try {
      const resp = await fetch("/api/defense/approvals", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-ABBX-CSRF-Token": csrfToken,
          Authorization: `Bearer ${oidcJwt.trim()}`,
        },
        body: JSON.stringify({
          approval_id: activeApproval.approval_id,
          verdict,
          reason: reason.trim(),
          confirmed_action_fingerprint_sha256: effectiveFingerprint,
          explicit_confirmation: true,
        }),
      });
      const data = (await resp.json()) as Record<string, unknown>;
      if (!resp.ok) {
        setFeedback(`Approval action rejected (${resp.status}): ${JSON.stringify(data)}`);
      } else {
        setFeedback(`Recorded ${verdict} for ${activeApproval.approval_id} via verified OIDC human approver.`);
        setOidcJwt("");
        setConfirmedChecked(false);
        onDecisionRecorded?.();
      }
    } catch (err) {
      setFeedback(`Request failed: ${String(err)}`);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      className="entity-card"
      style={{ marginTop: "0.95rem" }}
      aria-label="Isolated Synthetic Approval Management Interface"
    >
      <div className="entity-card-head">
        <div>
          <span className="entity-type-tag">
            ISOLATED SYNTHETIC APPROVAL MANAGEMENT (OIDC RS256 + CSRF PROTECTED)
          </span>
          <h4>Pending &amp; Historical Human Approval Queue ({approvals.length})</h4>
          <code>
            Pending: {pendingApprovals.length} &middot; Historical Outcomes: {historicalApprovals.length}
          </code>
        </div>
        <span className={`severity-pill ${productionLocked || !controlsEnabled ? "info" : "high"}`}>
          {productionLocked
            ? "PRODUCTION LOCKED (READ-ONLY)"
            : controlsEnabled && syntheticEnvironmentEnabled
              ? "SYNTHETIC APPROVER CONTROLS ENABLED"
              : "CONTROLS DISABLED (READ-ONLY VIEW)"}
        </span>
      </div>

      <small className="facts-only">
        Read-only operator tokens (<code>X-ABBX-Operator-Token</code>) and acting agent identities can never authorize
        approval mutations. Decisions require an OIDC RS256 JWT (<code>abbx:human_approver</code>) bound to the exact
        pending <code>action_fingerprint_sha256</code>, a single-use <code>jti</code>, and an HttpOnly SameSite=Strict
        CSRF session. Production approval controls are unconditionally disabled.
      </small>

      {pendingApprovals.length === 0 ? (
        <div className="empty-inline" role="status" style={{ marginTop: "0.6rem" }}>
          No pending synthetic approval requests in this run.
        </div>
      ) : (
        <div className="entity-list" style={{ marginTop: "0.65rem" }}>
          {pendingApprovals.map((req) => {
            const corr = decisions.find((d) => d.decision_id === req.decision_id);
            const fp = req.action_fingerprint_sha256 ?? corr?.action_fingerprint_sha256 ?? "—";
            return (
              <div
                key={req.approval_id}
                className={`entity-card ${activeApproval?.approval_id === req.approval_id ? "selected-row" : ""}`}
                onClick={() => setSelectedApprovalId(req.approval_id)}
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault();
                    setSelectedApprovalId(req.approval_id);
                  }
                }}
              >
                <div className="entity-card-head">
                  <div>
                    <span className="entity-type-tag">SYNTHETIC APPROVAL REQUEST &middot; {req.status}</span>
                    <h4>
                      {req.requested_tool} ({req.requested_operation}) &rarr; {req.resource_id}
                    </h4>
                    <code>{req.approval_id} &middot; Action {req.action_id}</code>
                  </div>
                  <span className="severity-pill high">EXPIRES {req.expires_at_utc}</span>
                </div>
                <div className="entity-meta-grid">
                  <div>
                    <span>Agent Identity &amp; Authority Provenance</span>
                    <strong>
                      {req.requested_by_agent} &middot; service={req.service_identity_id ?? "verified-transport"} &middot;{" "}
                      grant={req.grant_id ?? corr?.grant_id ?? "scoped"}
                    </strong>
                  </div>
                  <div>
                    <span>Policy Decision Reason</span>
                    <strong>{req.reason_codes.join(", ") || "HUMAN_APPROVAL_REQUIRED"}</strong>
                  </div>
                  <div>
                    <span>Action Fingerprint (SHA-256)</span>
                    <strong>
                      <code>{fp}</code>
                    </strong>
                  </div>
                  <div>
                    <span>Relevant Evidence Posture</span>
                    <strong>
                      {corr?.evidence_posture ?? "VERIFIED"} &middot; policy {req.policy_version} &middot; non_overridable=
                      {String(req.non_overridable)}
                    </strong>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {!productionLocked && controlsEnabled && syntheticEnvironmentEnabled && activeApproval ? (
        <div
          className="entity-card"
          style={{ marginTop: "0.75rem", border: "1px solid rgba(251,191,36,0.35)" }}
          aria-label="Synthetic OIDC Approver Action Controls"
        >
          <h4>
            Authorize Decision for <code>{activeApproval.approval_id}</code> (Synthetic Test Env Only)
          </h4>
          <div style={{ display: "grid", gap: "0.5rem", marginTop: "0.5rem" }}>
            <input
              type="password"
              value={oidcJwt}
              onChange={(e) => setOidcJwt(e.target.value)}
              placeholder="Paste fingerprint-bound OIDC RS256 Approver JWT (never logged or stored)..."
              aria-label="OIDC RS256 Approver JWT"
              autoComplete="off"
              style={{
                padding: "0.45rem 0.6rem",
                borderRadius: "6px",
                border: "1px solid rgba(148,163,184,0.3)",
                background: "rgba(15,23,42,0.8)",
                color: "inherit",
              }}
            />
            <input
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              placeholder="Audit justification reason for approval, rejection, or cancellation..."
              aria-label="Approval decision audit reason"
              style={{
                padding: "0.45rem 0.6rem",
                borderRadius: "6px",
                border: "1px solid rgba(148,163,184,0.3)",
                background: "rgba(15,23,42,0.8)",
                color: "inherit",
              }}
            />
            <label style={{ display: "flex", alignItems: "center", gap: "0.45rem", fontSize: "0.83rem" }}>
              <input
                type="checkbox"
                checked={confirmedChecked}
                onChange={(e) => setConfirmedChecked(e.target.checked)}
              />
              <span>
                I explicitly confirm action fingerprint <code>{effectiveFingerprint}</code> on{" "}
                <code>{activeApproval.resource_id}</code>.
              </span>
            </label>
            <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
              <button
                type="button"
                className="subview-action-btn"
                disabled={submitting || activeApproval.non_overridable}
                onClick={() => submitDecision("APPROVED")}
              >
                Approve (Single-Use Lease)
              </button>
              <button
                type="button"
                className="subview-secondary-btn"
                disabled={submitting}
                onClick={() => submitDecision("REJECTED")}
              >
                Reject
              </button>
              <button
                type="button"
                className="subview-secondary-btn"
                disabled={submitting}
                onClick={() => submitDecision("CANCELLED")}
              >
                Cancel Request
              </button>
            </div>
            {feedback ? (
              <small className="facts-only" role="status">
                {feedback}
              </small>
            ) : null}
          </div>
        </div>
      ) : null}

      {historicalApprovals.length > 0 ? (
        <div style={{ marginTop: "0.75rem" }}>
          <span style={{ fontSize: "0.8rem", opacity: 0.85 }}>
            Historical Approval Outcomes ({historicalApprovals.length}):{" "}
            {historicalApprovals
              .map((h) => `${h.approval_id} [${h.status} · ${h.requested_tool} -> ${h.resource_id}]`)
              .join(", ")}
          </span>
        </div>
      ) : null}
    </div>
  );
}
