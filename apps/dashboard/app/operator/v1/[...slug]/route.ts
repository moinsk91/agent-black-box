import { NextRequest, NextResponse } from "next/server";

export const dynamic = "force-dynamic";

const apiBase = (process.env.ABB_API_URL ?? "http://localhost:8000").replace(/\/+$/, "");
const configuredTimeout = Number(process.env.DASHBOARD_UPSTREAM_TIMEOUT_MS ?? "8000");
const upstreamTimeoutMs = Number.isFinite(configuredTimeout)
  ? Math.max(1000, Math.min(30000, configuredTimeout))
  : 8000;
const SAFE_SEGMENT_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export async function GET(
  request: NextRequest,
  context: { params: Promise<{ slug: string[] }> }
) {
  const { slug } = await context.params;
  if (!Array.isArray(slug) || slug.length === 0 || slug.length > 6) {
    return NextResponse.json(
      {
        error: {
          code: "invalid_operator_route",
          message: "Unsupported operator API path.",
          details: {},
        },
      },
      { status: 404, headers: { "Cache-Control": "no-store" } }
    );
  }

  for (const segment of slug) {
    if (!segment || segment.includes("..") || !SAFE_SEGMENT_RE.test(segment)) {
      return NextResponse.json(
        {
          error: {
            code: "invalid_identifier",
            message: "Invalid path segment in operator API request.",
            details: {},
          },
        },
        { status: 400, headers: { "Cache-Control": "no-store" } }
      );
    }
  }

  const encodedPath = slug.map((part) => encodeURIComponent(part)).join("/");
  const queryString = request.nextUrl.searchParams.toString();
  const targetUrl = `${apiBase}/operator/v1/${encodedPath}${queryString ? `?${queryString}` : ""}`;

  // Forward only operator authentication headers; never attach privileged internal service tokens.
  const forwardHeaders: Record<string, string> = {
    Accept: "application/json",
  };
  const operatorToken = request.headers.get("x-abbx-operator-token");
  if (operatorToken) {
    forwardHeaders["X-ABBX-Operator-Token"] = operatorToken;
  }
  const authorization = request.headers.get("authorization");
  if (authorization) {
    forwardHeaders["Authorization"] = authorization;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), upstreamTimeoutMs);
  try {
    const response = await fetch(targetUrl, {
      method: "GET",
      headers: forwardHeaders,
      cache: "no-store",
      signal: controller.signal,
    });
    const text = await response.text();
    return new NextResponse(text, {
      status: response.status,
      headers: {
        "Content-Type": response.headers.get("content-type") ?? "application/json",
        "Cache-Control": "no-store",
      },
    });
  } catch {
    return NextResponse.json(
      {
        error: {
          code: "operator_api_unavailable",
          message: "Upstream Agent Black Box API (/operator/v1) is unreachable.",
          details: {},
        },
      },
      { status: 502, headers: { "Cache-Control": "no-store" } }
    );
  } finally {
    clearTimeout(timer);
  }
}
