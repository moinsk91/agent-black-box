import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";

const apiBase = (process.env.ABB_API_URL ?? "http://localhost:8000").replace(/\/+$/, "");
const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const SESSION_COOKIE_NAME = "abbx_synth_apr_sid";
const CSRF_HEADER_NAME = "x-abbx-csrf-token";

// Ephemeral per-process HMAC key if not explicitly supplied in isolated test env
const PROCESS_CSRF_SECRET =
  process.env.ABB_SYNTHETIC_APPROVAL_CSRF_SECRET ?? randomBytes(32).toString("hex");

function isProductionMode(): boolean {
  return (process.env.APP_ENV ?? "development").trim().toLowerCase() === "production";
}

function isSyntheticAdminEnabled(): boolean {
  const flag = (process.env.ABB_ENABLE_TEST_DEFENSE_ADMIN ?? "false").trim().toLowerCase();
  return !isProductionMode() && ["1", "true", "yes", "on"].includes(flag);
}

function computeCsrfToken(sessionId: string): string {
  return createHmac("sha256", PROCESS_CSRF_SECRET).update(sessionId, "utf8").digest("hex");
}

function verifyCsrfToken(sessionId: string, candidate: string): boolean {
  if (!sessionId || !candidate) return false;
  const expected = Buffer.from(computeCsrfToken(sessionId), "utf8");
  const actual = Buffer.from(candidate, "utf8");
  if (expected.length !== actual.length) return false;
  return timingSafeEqual(expected, actual);
}

export async function GET(request: NextRequest) {
  if (isProductionMode()) {
    return NextResponse.json(
      {
        productionLocked: true,
        controlsEnabled: false,
        disclosure:
          "Approval controls are unconditionally disabled in production mode (APP_ENV=production).",
      },
      { status: 200, headers: { "Cache-Control": "no-store" } }
    );
  }

  const existingSid = request.cookies.get(SESSION_COOKIE_NAME)?.value;
  const sid = existingSid && SAFE_ID_RE.test(existingSid) ? existingSid : `apr_sess_${randomBytes(16).toString("hex")}`;
  const csrfToken = computeCsrfToken(sid);

  const res = NextResponse.json(
    {
      productionLocked: false,
      controlsEnabled: isSyntheticAdminEnabled(),
      csrfToken,
      requiredAuth: "OIDC RS256 Bearer JWT (role=abbx:human_approver, jti single-use, fingerprint-bound)",
      disclosure:
        "ISOLATED SYNTHETIC TEST APPROVAL CONSOLE: Read-only operator tokens and agent identities are strictly rejected.",
    },
    { status: 200, headers: { "Cache-Control": "no-store" } }
  );

  res.cookies.set(SESSION_COOKIE_NAME, sid, {
    httpOnly: true,
    sameSite: "strict",
    secure: request.nextUrl.protocol === "https:",
    path: "/api/defense/approvals",
    maxAge: 1800,
  });
  return res;
}

export async function POST(request: NextRequest) {
  if (isProductionMode()) {
    return NextResponse.json(
      { error: "approval_controls_disabled_in_production" },
      { status: 403, headers: { "Cache-Control": "no-store" } }
    );
  }
  if (!isSyntheticAdminEnabled()) {
    return NextResponse.json(
      { error: "approval_controls_disabled_outside_test_env" },
      { status: 403, headers: { "Cache-Control": "no-store" } }
    );
  }

  // Read-only operator tokens must NEVER authorize approval mutations
  if (request.headers.get("x-abbx-operator-token")) {
    return NextResponse.json(
      { error: "operator_token_forbidden_for_approval_mutations" },
      { status: 403, headers: { "Cache-Control": "no-store" } }
    );
  }

  // Origin / same-origin defense + double-submit HttpOnly session HMAC CSRF verification
  const origin = request.headers.get("origin");
  if (origin && origin !== request.nextUrl.origin) {
    return NextResponse.json(
      { error: "csrf_cross_origin_rejected" },
      { status: 403, headers: { "Cache-Control": "no-store" } }
    );
  }
  const sid = request.cookies.get(SESSION_COOKIE_NAME)?.value ?? "";
  const suppliedCsrf = request.headers.get(CSRF_HEADER_NAME) ?? "";
  if (!verifyCsrfToken(sid, suppliedCsrf)) {
    return NextResponse.json(
      { error: "csrf_token_validation_failed" },
      { status: 403, headers: { "Cache-Control": "no-store" } }
    );
  }

  const oidcHeader = request.headers.get("authorization") ?? "";
  if (!oidcHeader.startsWith("Bearer ")) {
    return NextResponse.json(
      { error: "missing_oidc_approver_bearer_jwt" },
      { status: 401, headers: { "Cache-Control": "no-store" } }
    );
  }

  let body: Record<string, unknown>;
  try {
    body = (await request.json()) as Record<string, unknown>;
  } catch {
    return NextResponse.json({ error: "invalid_json_body" }, { status: 400 });
  }

  const approvalId = String(body.approval_id ?? "").trim();
  const verdict = String(body.verdict ?? "").trim().toUpperCase();
  const reason = String(body.reason ?? "").trim();
  const confirmedFp = String(body.confirmed_action_fingerprint_sha256 ?? "").trim();
  const explicitConfirm = body.explicit_confirmation === true;

  if (!SAFE_ID_RE.test(approvalId)) {
    return NextResponse.json({ error: "invalid_approval_id" }, { status: 400 });
  }
  if (!["APPROVED", "REJECTED", "CANCELLED"].includes(verdict)) {
    return NextResponse.json({ error: "invalid_approval_verdict" }, { status: 400 });
  }
  if (!explicitConfirm || confirmedFp.length < 16 || reason.length < 3) {
    return NextResponse.json(
      { error: "explicit_confirmation_fingerprint_and_reason_required" },
      { status: 400 }
    );
  }

  const upstreamResp = await fetch(
    `${apiBase}/admin/defense/v1/approvals/${encodeURIComponent(approvalId)}/decide-oidc`,
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: oidcHeader,
      },
      body: JSON.stringify({
        verdict,
        reason,
        confirmed_action_fingerprint_sha256: confirmedFp,
        explicit_confirmation: true,
      }),
      cache: "no-store",
    }
  );

  const rawText = await upstreamResp.text();
  return new NextResponse(rawText, {
    status: upstreamResp.status,
    headers: {
      "Content-Type": upstreamResp.headers.get("content-type") ?? "application/json",
      "Cache-Control": "no-store",
    },
  });
}
