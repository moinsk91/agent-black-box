import { NextRequest, NextResponse } from "next/server";
import { loadDashboardData } from "@/lib/data";

export const dynamic = "force-dynamic";

const SAFE_QUERY_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export async function GET(request: NextRequest) {
  const rawRunId = request.nextUrl.searchParams.get("run_id")?.trim() || undefined;
  const rawResourceId = request.nextUrl.searchParams.get("resource_id")?.trim() || undefined;

  if (rawRunId && !SAFE_QUERY_ID_RE.test(rawRunId)) {
    return NextResponse.json(
      { error: "invalid_query_parameter", field: "run_id" },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }
  if (rawResourceId && !SAFE_QUERY_ID_RE.test(rawResourceId)) {
    return NextResponse.json(
      { error: "invalid_query_parameter", field: "resource_id" },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }

  const preferLiveEmpty =
    request.nextUrl.searchParams.get("prefer_live_empty") === "true" ||
    Boolean(rawRunId);
  const data = await loadDashboardData(rawRunId, rawResourceId, {
    preferLiveEmpty,
  });
  return NextResponse.json(data, { headers: { "Cache-Control": "no-store" } });
}
