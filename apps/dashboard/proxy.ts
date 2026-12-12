import {
  NextRequest,
  NextResponse,
} from "next/server";

type RateLimitDecision = {
  allowed: boolean;
  limit: number;
  remaining: number;
  retry_after: number;
  window_seconds: number;
};

function envTrue(
  name: string,
  defaultValue = "false",
): boolean {
  return (
    process.env[name] ?? defaultValue
  ).toLowerCase() === "true";
}

function rateLimitKey(
  request: NextRequest,
): string {
  if (envTrue("ABB_TRUST_PROXY_HEADERS")) {
    const forwarded =
      request.headers.get("x-forwarded-for");

    if (forwarded) {
      const first =
        forwarded.split(",", 1)[0]?.trim();

      if (first) {
        return first;
      }
    }

    const realIp =
      request.headers.get("x-real-ip");

    if (realIp?.trim()) {
      return realIp.trim();
    }
  }

  return "global";
}

function rateHeaders(
  decision: RateLimitDecision,
): Record<string, string> {
  return {
    "RateLimit-Limit":
      String(decision.limit),
    "RateLimit-Remaining":
      String(Math.max(0, decision.remaining)),
  };
}

function isProduction(): boolean {
  return (process.env.APP_ENV ?? "development").trim().toLowerCase() === "production";
}

export default async function proxy(
  request: NextRequest,
) {
  const url = (
    process.env.ABB_SHARED_RATE_LIMIT_URL ?? ""
  ).trim();

  if (!url) {
    if (isProduction()) {
      // Fail closed: production dashboard must not serve without the shared rate limiter.
      return NextResponse.json(
        { detail: { error: "shared_rate_limit_not_configured" } },
        { status: 503, headers: { "Cache-Control": "no-store" } },
      );
    }
    return NextResponse.next();
  }

  const token = (
    process.env.ABB_INTERNAL_SERVICE_TOKEN_DASHBOARD
      ?? ""
  ).trim();

  const failClosed =
    envTrue(
      "ABB_RATE_LIMIT_FAIL_CLOSED",
      isProduction() ? "true" : "false",
    );

  if (!token) {
    if (!failClosed) {
      return NextResponse.next();
    }

    return NextResponse.json(
      {
        detail: {
          error: "shared_rate_limit_unavailable",
        },
      },
      {
        status: 503,
        headers: {
          "Cache-Control": "no-store",
        },
      },
    );
  }

  try {
    const timeoutMs = Number(
      process.env.ABB_RATE_LIMIT_TIMEOUT_MS
        ?? "1500",
    );

    const response = await fetch(
      url,
      {
        method: "POST",
        cache: "no-store",
        signal: AbortSignal.timeout(timeoutMs),
        headers: {
          "Content-Type": "application/json",
          "X-AgentBB-Service-Identity": "dashboard",
          "X-AgentBB-Service-Token": token,
        },
        body: JSON.stringify({
          scope: "dashboard",
          key: rateLimitKey(request),
        }),
      },
    );

    if (!response.ok) {
      throw new Error(
        "rate_limit_service_error",
      );
    }

    const decision =
      (await response.json()) as RateLimitDecision;

    if (!decision.allowed) {
      return NextResponse.json(
        {
          detail: {
            error: "rate_limit_exceeded",
          },
        },
        {
          status: 429,
          headers: {
            ...rateHeaders(decision),
            "Retry-After":
              String(
                Math.max(
                  1,
                  decision.retry_after,
                ),
              ),
            "Cache-Control": "no-store",
          },
        },
      );
    }

    const next = NextResponse.next();

    for (
      const [name, value]
      of Object.entries(
        rateHeaders(decision),
      )
    ) {
      next.headers.set(name, value);
    }

    return next;
  } catch {
    if (!failClosed) {
      return NextResponse.next();
    }

    return NextResponse.json(
      {
        detail: {
          error: "shared_rate_limit_unavailable",
        },
      },
      {
        status: 503,
        headers: {
          "Cache-Control": "no-store",
        },
      },
    );
  }
}

export const config = {
  matcher: [
    "/((?!_next/static|_next/image|favicon.ico).*)",
  ],
};
