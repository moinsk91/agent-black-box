# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Tests for AbbxClient HTTP behavior, failure modes, pagination, and bounded watch polling."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from abbx_cli.auth import resolve_auth_credentials
from abbx_cli.client import AbbxClient
from abbx_cli.commands.watch import run_bounded_watch
from abbx_cli.config import CliConfig
from abbx_cli.errors import (
    EXIT_AUTH_ERROR,
    EXIT_NETWORK_OR_UPSTREAM,
    AbbxError,
)
from abbx_cli.output import OutputContext, OutputFormat
from tests.conftest import build_synthetic_swarm_dashboard_payload


def test_client_rejects_demo_fixture_fallback_when_live_backend_fails() -> None:
    demo_payload = build_synthetic_swarm_dashboard_payload(source="demo", data_state="demo_fixture")
    transport = httpx.MockTransport(lambda _req: httpx.Response(200, json=demo_payload))
    with AbbxClient(CliConfig(), transport=transport) as client, pytest.raises(AbbxError) as exc:
        client.fetch_dashboard_data()
    assert exc.value.code == "demo_fallback_rejected"
    assert exc.value.exit_code == EXIT_NETWORK_OR_UPSTREAM


@pytest.mark.parametrize(
    ("status_code", "headers", "body", "expected_code", "expected_exit"),
    [
        (401, {}, b'{"error":"unauthorized"}', "authentication_required", EXIT_AUTH_ERROR),
        (403, {}, b'{"error":"forbidden"}', "authorization_denied", EXIT_AUTH_ERROR),
        (302, {"Location": "https://team.cloudflareaccess.com/login"}, b"", "unexpected_redirect", EXIT_AUTH_ERROR),
        (429, {"Retry-After": "12"}, b'{"error":"rate_limit"}', "rate_limited", EXIT_NETWORK_OR_UPSTREAM),
        (503, {}, b'{"error":"unavailable"}', "upstream_server_error", EXIT_NETWORK_OR_UPSTREAM),
        (200, {}, b"<html>Login Gate</html>", "malformed_json_response", EXIT_NETWORK_OR_UPSTREAM),
        (200, {}, b'{"incomplete": true}', "invalid_dashboard_contract", EXIT_NETWORK_OR_UPSTREAM),
    ],
)
def test_client_http_error_and_malformed_response_handling(
    status_code: int,
    headers: dict[str, str],
    body: bytes,
    expected_code: str,
    expected_exit: int,
) -> None:
    transport = httpx.MockTransport(lambda _req: httpx.Response(status_code, headers=headers, content=body))
    with AbbxClient(CliConfig(), transport=transport) as client, pytest.raises(AbbxError) as exc:
        client.fetch_dashboard_data()
    assert exc.value.code == expected_code
    assert exc.value.exit_code == expected_exit


def test_client_timeout_and_oversized_response_handling() -> None:
    def _timeout_handler(req: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=req)

    with AbbxClient(CliConfig(timeout_seconds=2.0), transport=httpx.MockTransport(_timeout_handler)) as client:
        with pytest.raises(AbbxError) as exc:
            client.fetch_dashboard_data()
        assert exc.value.code == "request_timeout"
        assert exc.value.exit_code == EXIT_NETWORK_OR_UPSTREAM

    oversized_cfg = CliConfig(max_response_bytes=128)
    big_body = json.dumps(build_synthetic_swarm_dashboard_payload()).encode("utf-8")
    with AbbxClient(
        oversized_cfg, transport=httpx.MockTransport(lambda _r: httpx.Response(200, content=big_body))
    ) as c2:
        with pytest.raises(AbbxError) as exc_big:
            c2.fetch_dashboard_data()
        assert exc_big.value.code == "response_too_large"


def test_client_sends_verified_auth_headers_over_https() -> None:
    captured_headers: dict[str, str] = {}

    def _handler(req: httpx.Request) -> httpx.Response:
        captured_headers.update(dict(req.headers))
        assert req.url.params.get("prefer_live_empty") == "true"
        return httpx.Response(200, json=build_synthetic_swarm_dashboard_payload())

    creds = resolve_auth_credentials({"ABBX_BEARER_TOKEN": "op_token_" + ("ab" * 20)})
    cfg = CliConfig(base_url="https://gateway.example.com")
    with AbbxClient(cfg, creds, transport=httpx.MockTransport(_handler)) as client:
        data = client.fetch_dashboard_data(run_id="run_swarm_demo_001")
    assert data["runId"] == "run_swarm_demo_001"
    assert captured_headers["authorization"].startswith("Bearer op_token_")


def test_watch_deduplication_backoff_and_graceful_ctrl_c(capsys: pytest.CaptureFixture[str]) -> None:
    polls = [0]
    sleeps: list[float] = []

    def _poll_handler(_req: httpx.Request) -> httpx.Response:
        polls[0] += 1
        if polls[0] == 1:
            return httpx.Response(200, json=build_synthetic_swarm_dashboard_payload())
        if polls[0] == 2:
            # Transient 503 triggers bounded exponential backoff
            return httpx.Response(503, content=b"temporary outage")
        # Poll 3 returns original 3 events + 1 brand-new event -> only the 1 new event should emit!
        return httpx.Response(
            200,
            json=build_synthetic_swarm_dashboard_payload(
                extra_event={
                    "event_id": "evt_swarm_004",
                    "timestamp": "2026-12-20T10:00:09Z",
                    "event_type": "audit_note",
                    "actor": "LedgerToolAgent",
                    "summary": "New event on poll 3",
                    "evidence_class": "DIRECT",
                    "confidence": 0.9,
                    "integrity": "unverified",
                }
            ),
        )

    out = OutputContext(output_format=OutputFormat.JSONL, no_color=True, non_interactive=True)
    with AbbxClient(CliConfig(), transport=httpx.MockTransport(_poll_handler)) as client:
        summary = run_bounded_watch(
            out,
            client,
            kind="events",
            run_id="run_swarm_demo_001",
            interval=2.0,
            max_polls=2,
            max_failures=3,
            sleep_fn=sleeps.append,
        )

    captured = capsys.readouterr()
    stdout_lines = [json.loads(ln) for ln in captured.out.splitlines() if ln.strip()]
    assert summary["polls_completed"] == 2
    assert summary["unique_records_emitted"] == 4
    assert [r["event_id"] for r in stdout_lines] == [
        "evt_swarm_001",
        "evt_swarm_002",
        "evt_swarm_003",
        "evt_swarm_004",
    ]
    assert sleeps == [2.0, 2.0]  # 1 poll interval + 1 backoff interval
    assert "SSE/WebSocket streaming is not exposed" in captured.err

    # Verify graceful KeyboardInterrupt (Ctrl+C) exits cleanly without traceback
    def _ctrl_c_sleep(_sec: float) -> None:
        raise KeyboardInterrupt

    with AbbxClient(
        CliConfig(),
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=build_synthetic_swarm_dashboard_payload())),
    ) as c_int:
        res_int: dict[str, Any] = run_bounded_watch(
            out,
            c_int,
            kind="incidents",
            run_id="run_swarm_demo_001",
            interval=2.0,
            sleep_fn=_ctrl_c_sleep,
        )
    assert res_int["polls_completed"] == 1
    assert res_int["unique_records_emitted"] == 1
