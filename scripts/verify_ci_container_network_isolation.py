#!/usr/bin/env python3
"""Disposable Container Isolation, Network Egress Containment & Gateway Bypass Acceptance (Batches 9, 11, 12).

Designed to execute ONLY on isolated disposable GitHub Actions Linux runners.
Creates non-root, read-only, cap-dropped synthetic containers labeled `abbx.managed=true`
and `abbx.ci_run_id=<run_id>`, validates actual container pause/resume, actual TCP egress
quarantine/recovery, and actual gateway-authenticated backend bypass rejection, then
cleans up ONLY resources tagged with its own `<run_id>`.
"""

from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from packages.runtime_defense.isolation_network import (
    DefaultDenyNetworkEgressManager,
    DisposableContainerIsolationAdapter,
    DockerCliDisposableDriver,
    GatewayBoundaryAuthenticator,
    IsolationSecurityError,
)


def _run(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=45)


def _probe_http(container: str, url: str, headers: dict[str, str] | None = None) -> tuple[int, str]:
    hdr_json = json.dumps(headers or {})
    py_code = (
        "import json, urllib.request, urllib.error\n"
        f"req = urllib.request.Request({url!r}, headers=json.loads({hdr_json!r}))\n"
        "try:\n"
        "  r = urllib.request.urlopen(req, timeout=2.5)\n"
        "  print(r.status, r.read().decode('utf-8', 'replace'))\n"
        "except urllib.error.HTTPError as e:\n"
        "  print(e.code, e.read().decode('utf-8', 'replace'))\n"
        "except Exception as e:\n"
        "  print(0, type(e).__name__, str(e))\n"
    )
    proc = _run(["docker", "exec", container, "python3", "-c", py_code], check=False)
    out = (proc.stdout or proc.stderr or "").strip()
    parts = out.split(" ", 1)
    try:
        code = int(parts[0])
    except ValueError:
        code = 0
    return code, parts[1] if len(parts) > 1 else out


def _container_ip(container: str, network: str) -> str:
    proc = _run(
        ["docker", "inspect", "-f", f"{{{{(index .NetworkSettings.Networks \"{network}\").IPAddress}}}}", container],
        check=True,
    )
    return proc.stdout.strip()


def main() -> int:
    run_id = f"ci_{secrets.token_hex(6)}"
    net_egress = f"abbx-egress-{run_id}"
    net_internal = f"abbx-internal-{run_id}"
    net_unauth = f"abbx-unauth-{run_id}"

    c_approved = f"abbx-approved-{run_id}"
    c_unauth = f"abbx-unauth-dst-{run_id}"
    c_backend = f"abbx-backend-{run_id}"
    c_target = f"abbx-workload-target-{run_id}"
    c_control = f"abbx-workload-control-{run_id}"
    c_unlabeled = f"abbx-unlabeled-{run_id}"

    created_containers: list[str] = []
    created_networks: list[str] = []
    shared_secret = "abbx_ci_disposable_gw_secret_" + secrets.token_hex(8)
    gw_auth = GatewayBoundaryAuthenticator(shared_secret=shared_secret, gateway_id="gw_ci_01")

    results: dict[str, object] = {"ci_run_id": run_id, "checks": {}}

    try:
        for net, flags in (
            (net_egress, ["--internal"]),
            (net_internal, ["--internal"]),
            (net_unauth, ["--internal"]),
        ):
            _run(["docker", "network", "create", "--label", f"abbx.ci_run_id={run_id}", *flags, net])
            created_networks.append(net)

        simple_srv = (
            "import http.server, json\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "  def do_GET(self):\n"
            "    self.send_response(200); self.end_headers(); self.wfile.write(b'{\"ok\":true}')\n"
            "  def log_message(self, *a): pass\n"
            "http.server.HTTPServer(('0.0.0.0', 8080), H).serve_forever()\n"
        )
        backend_srv = (
            "import hashlib, hmac, http.server, json, os, time\n"
            "SEC = os.environ['GW_SECRET'].encode()\n"
            "class H(http.server.BaseHTTPRequestHandler):\n"
            "  def do_GET(self):\n"
            "    h = {k.lower(): v for k, v in self.headers.items()}\n"
            "    gw, t, p, s, tl, ts, sig = (h.get(x, '') for x in ("
            "'x-abbx-gateway-id','x-abbx-tenant-id','x-abbx-verified-principal',"
            "'x-abbx-session-binding','x-abbx-tool-name','x-abbx-gateway-ts','x-abbx-gateway-auth'))\n"
            "    spoof = h.get('x-agent-id', '')\n"
            "    if not (gw and t and p and s and tl and ts and sig) or (spoof and spoof != p) or t != 'tenant_alpha':\n"
            "      self.send_response(403); self.end_headers(); self.wfile.write(b'{\"error\":\"gateway_auth_denied\"}'); return\n"
            "    exp = hmac.new(SEC, f'{gw}|{t}|{p}|{s}|{tl}|{ts}'.encode(), hashlib.sha256).hexdigest()\n"
            "    if not hmac.compare_digest(sig, exp):\n"
            "      self.send_response(403); self.end_headers(); self.wfile.write(b'{\"error\":\"bad_sig\"}'); return\n"
            "    self.send_response(200); self.end_headers(); self.wfile.write(b'{\"protected_backend\":\"authorized\"}')\n"
            "  def log_message(self, *a): pass\n"
            "http.server.HTTPServer(('0.0.0.0', 8090), H).serve_forever()\n"
        )
        workload_loop = (
            "import time, pathlib\n"
            "n = 0\n"
            "while True:\n"
            "  n += 1\n"
            "  pathlib.Path('/tmp/heartbeat.txt').write_text(str(n))\n"
            "  time.sleep(0.2)\n"
        )

        common_hardening = [
            "--user", "65532:65532",
            "--read-only",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges:true",
            "--memory", "128m",
            "--cpus", "0.5",
            "--tmpfs", "/tmp:rw,noexec,nosuid,size=16m",
        ]

        # Start approved destination, unauthorized destination, and protected backend
        _run(["docker", "run", "-d", "--name", c_approved, "--network", net_egress, *common_hardening,
              "--label", f"abbx.ci_run_id={run_id}", "python:3.12-slim", "python3", "-c", simple_srv])
        created_containers.append(c_approved)

        _run(["docker", "run", "-d", "--name", c_unauth, "--network", net_unauth, *common_hardening,
              "--label", f"abbx.ci_run_id={run_id}", "python:3.12-slim", "python3", "-c", simple_srv])
        created_containers.append(c_unauth)

        _run(["docker", "run", "-d", "--name", c_backend, "--network", net_internal, *common_hardening,
              "-e", f"GW_SECRET={shared_secret}", "--label", f"abbx.ci_run_id={run_id}",
              "python:3.12-slim", "python3", "-c", backend_srv])
        created_containers.append(c_backend)

        # Start managed target workload, managed control workload, and unlabeled container (negative control)
        for cname in (c_target, c_control):
            _run(["docker", "run", "-d", "--name", cname, "--network", net_egress, *common_hardening,
                  "--label", "abbx.managed=true", "--label", f"abbx.ci_run_id={run_id}",
                  "python:3.12-slim", "python3", "-c", workload_loop])
            created_containers.append(cname)
        # Attach target to internal net only for gateway-auth verification test (unauthenticated direct call must fail!)
        _run(["docker", "network", "connect", net_internal, c_target])

        _run(["docker", "run", "-d", "--name", c_unlabeled, "--network", net_egress, *common_hardening,
              "--label", f"abbx.ci_run_id={run_id}", "python:3.12-slim", "sleep", "300"])
        created_containers.append(c_unlabeled)

        time.sleep(1.5)

        driver = DockerCliDisposableDriver(expected_ci_run_id=run_id)
        iso = DisposableContainerIsolationAdapter(driver=driver)
        net_mgr = DefaultDenyNetworkEgressManager(container_adapter=iso, driver=driver)

        # Register managed workloads
        iso.register_workload(
            workload_id="wl_target", tenant_id="tenant_alpha", container_id=c_target,
            image_ref="python:3.12-slim", ci_run_id=run_id,
        )
        iso.register_workload(
            workload_id="wl_control", tenant_id="tenant_alpha", container_id=c_control,
            image_ref="python:3.12-slim", ci_run_id=run_id,
        )

        # Unlabeled container MUST be rejected!
        unlabeled_rejected = False
        try:
            iso.register_workload(
                workload_id="wl_unlabeled", tenant_id="tenant_alpha", container_id=c_unlabeled,
                image_ref="python:3.12-slim", ci_run_id=run_id,
            )
        except IsolationSecurityError as exc:
            unlabeled_rejected = exc.code == "unverified_container_ownership"
        assert unlabeled_rejected, "Unlabeled container must be rejected"

        # BATCH 9 & v1.6.0 BATCH 27: Real container pause/resume + measured infrastructure latency
        t_pause_0 = time.perf_counter_ns()
        ack_pause = iso.pause_workload(
            workload_id="wl_target", tenant_id="tenant_alpha",
            caller_id="op:containment", caller_role="CONTAINMENT_OPERATOR",
        )
        container_pause_confirm_ms = round((time.perf_counter_ns() - t_pause_0) / 1_000_000.0, 4)
        assert ack_pause.status == "CONFIRMED_DISPOSABLE_CONTAINER_ISOLATION"
        assert not iso.is_task_admitted(workload_id="wl_target", tenant_id="tenant_alpha")
        assert iso.is_task_admitted(workload_id="wl_control", tenant_id="tenant_alpha")
        ctrl_hb_1 = int(_run(["docker", "exec", c_control, "cat", "/tmp/heartbeat.txt"]).stdout.strip())
        time.sleep(0.6)
        ctrl_hb_2 = int(_run(["docker", "exec", c_control, "cat", "/tmp/heartbeat.txt"]).stdout.strip())
        assert ctrl_hb_2 > ctrl_hb_1, "Control workload should remain unaffected while target is paused"

        t_res_0 = time.perf_counter_ns()
        ack_resume = iso.resume_workload(
            workload_id="wl_target", tenant_id="tenant_alpha",
            caller_id="op:containment", caller_role="CONTAINMENT_OPERATOR",
        )
        container_resume_confirm_ms = round((time.perf_counter_ns() - t_res_0) / 1_000_000.0, 4)
        assert ack_resume.status == "CONFIRMED_RECOVERY"
        assert iso.is_task_admitted(workload_id="wl_target", tenant_id="tenant_alpha")
        results["checks"]["batch9_container_isolation"] = "PASS"

        # BATCH 11 & v1.6.0 BATCH 27: Real disposable network connectivity & measured quarantine/recovery latency
        net_mgr.set_egress_policy(
            tenant_id="tenant_alpha", workload_id="wl_target",
            allowed_destinations=[f"{c_approved}:8080"],
            egress_network_name=net_egress,
            caller_id="op:containment", caller_role="CONTAINMENT_OPERATOR",
        )
        c_ok, _ = _probe_http(c_target, f"http://{c_approved}:8080/")
        assert c_ok == 200, f"Approved destination should be reachable, got {c_ok}"

        c_denied_net, _ = _probe_http(c_target, f"http://{c_unauth}:8080/")
        assert c_denied_net == 0, f"Unauthorized destination must be unreachable, got {c_denied_net}"

        t_netq_0 = time.perf_counter_ns()
        q_ev = net_mgr.quarantine_workload_egress(
            tenant_id="tenant_alpha", workload_id="wl_target",
            caller_id="op:containment", caller_role="CONTAINMENT_OPERATOR",
        )
        assert q_ev["confirmed"] is True
        c_after_q, _ = _probe_http(c_target, f"http://{c_approved}:8080/")
        network_quarantine_confirm_ms = round((time.perf_counter_ns() - t_netq_0) / 1_000_000.0, 4)
        assert c_after_q == 0, f"Quarantined workload must lose egress to approved destination, got {c_after_q}"

        # Unrelated control workload MUST still reach approved destination
        c_ctrl_ok, _ = _probe_http(c_control, f"http://{c_approved}:8080/")
        assert c_ctrl_ok == 200, f"Control workload must remain unaffected, got {c_ctrl_ok}"

        # Restart quarantined workload -> isolation persists across restart!
        _run(["docker", "restart", c_target])
        time.sleep(0.8)
        c_after_restart, _ = _probe_http(c_target, f"http://{c_approved}:8080/")
        assert c_after_restart == 0, "Network quarantine must persist across workload restart"

        # Authorized recovery restores connectivity
        t_netr_0 = time.perf_counter_ns()
        r_ev = net_mgr.restore_workload_egress(
            tenant_id="tenant_alpha", workload_id="wl_target",
            caller_id="op:containment", caller_role="CONTAINMENT_OPERATOR",
        )
        assert r_ev["confirmed"] is True
        c_restored, _ = _probe_http(c_target, f"http://{c_approved}:8080/")
        network_recovery_confirm_ms = round((time.perf_counter_ns() - t_netr_0) / 1_000_000.0, 4)
        assert c_restored == 200, f"Restored workload should reach approved destination, got {c_restored}"
        results["checks"]["batch11_network_containment"] = "PASS"
        results["actual_infrastructure_latency_ms"] = {
            "dispatch_to_container_state_confirmation_ms": container_pause_confirm_ms,
            "container_recovery_confirmation_ms": container_resume_confirm_ms,
            "dispatch_to_network_connectivity_confirmation_ms": network_quarantine_confirm_ms,
            "network_recovery_to_verified_availability_ms": network_recovery_confirm_ms,
            "disclosure": "Measured against real Linux Docker containers/networks on CI runner; separated from sub-ms in-memory planning.",
        }

        # BATCH 12: Gateway Bypass Prevention (direct access rejected; gateway-signed accepted; cross-tenant/spoof rejected)
        direct_code, _ = _probe_http(c_target, f"http://{c_backend}:8090/")
        assert direct_code == 403, f"Direct unauthenticated backend access must be denied (403), got {direct_code}"

        signed_hdrs = gw_auth.sign_backend_headers(
            tenant_id="tenant_alpha", verified_principal="agent:finance-worker",
            session_id="sess_ci_01", tool_name="read_document",
        )
        gw_ok_code, _ = _probe_http(c_target, f"http://{c_backend}:8090/", headers=signed_hdrs)
        assert gw_ok_code == 200, f"Gateway-authenticated backend call must succeed (200), got {gw_ok_code}"

        spoof_hdrs = dict(signed_hdrs)
        spoof_hdrs["X-Agent-Id"] = "agent:spoofed-admin"
        spoof_code, _ = _probe_http(c_target, f"http://{c_backend}:8090/", headers=spoof_hdrs)
        assert spoof_code == 403, f"Agent-supplied identity spoof must be rejected (403), got {spoof_code}"

        xtenant_hdrs = gw_auth.sign_backend_headers(
            tenant_id="tenant_beta", verified_principal="agent:finance-worker",
            session_id="sess_ci_01", tool_name="read_document",
        )
        xtenant_code, _ = _probe_http(c_target, f"http://{c_backend}:8090/", headers=xtenant_hdrs)
        assert xtenant_code == 403, f"Cross-tenant backend access must be rejected (403), got {xtenant_code}"
        results["checks"]["batch12_gateway_bypass_prevention"] = "PASS"

        print("DISPOSABLE_CONTAINER_NETWORK_GATEWAY_PASS")
        print(json.dumps(results, indent=2, sort_keys=True))
        return 0
    finally:
        for c in reversed(created_containers):
            subprocess.run(["docker", "rm", "-f", c], capture_output=True, timeout=15)
        for n in reversed(created_networks):
            subprocess.run(["docker", "network", "rm", n], capture_output=True, timeout=15)


if __name__ == "__main__":
    sys.exit(main())
