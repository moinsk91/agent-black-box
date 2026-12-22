#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""ABBX AI v1.7.1 release image inventory, per-image Trivy scan & CycloneDX SBOM generator (Batches 7-9).

Derives the image inventory from the actual Compose files (never from a hard-coded list), builds or pulls
each image on a DISPOSABLE CI runner, de-duplicates by resolved image ID, scans each unique image
individually with pinned Trivy, writes one CycloneDX SBOM per unique image and a coverage matrix that
maps every Compose service to the scan + SBOM that covers it. Any image that cannot be built, pulled,
scanned or SBOM'd makes `coverage_complete = false`. Never modifies host Docker resources outside this run.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
TRIVY_IMAGE = "ghcr.io/aquasecurity/trivy:0.58.2"
COMPOSE_SETS = {  # production file is an OVERLAY: it must be combined with the base file
    "docker-compose.yml": ["docker-compose.yml"],
    "docker-compose.yml+docker-compose.production.yml": ["docker-compose.yml", "docker-compose.production.yml"],
}
EXTRA_DOCKERFILES = {  # supported but not in Compose: (tag, dockerfile, context)
    "abbx-mcp-security-gateway:ci": ("services/mcp-security-gateway/Dockerfile", "."),
}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")

PG_CANDIDATES = {
    "pg16-alpine-floating-as-is": "FROM postgres:16-alpine\n",
    "pg16-alpine-apk-upgrade": "FROM postgres:16-alpine\nRUN apk upgrade --no-cache\n",
    "pg16-alpine-apk-upgrade-distro-gosu": (
        "FROM postgres:16-alpine\n"
        "RUN apk upgrade --no-cache && apk add --no-cache gosu && rm -f /usr/local/bin/gosu "
        "&& ln -s /usr/bin/gosu /usr/local/bin/gosu && gosu --version\n"
    ),
    "pg16-bookworm": "FROM postgres:16-bookworm\n",
    "pg16-trixie": "FROM postgres:16-trixie\n",
}


def run(cmd: list[str], *, check: bool = True, timeout: int = 1800, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout, cwd=ROOT, env=env)


def _f_args(files: list[str]) -> list[str]:
    out: list[str] = []
    for f in files:
        out += ["-f", f]
    return out


def compose_config(files: list[str], env_file: Path) -> dict[str, Any]:
    """`docker compose config` with dummy values for `${VAR:?}` required variables (never secrets)."""
    extra: dict[str, str] = {}
    for _ in range(80):
        lines = env_file.read_text(encoding="utf-8").splitlines() if env_file.exists() else []
        env_file.write_text("\n".join(lines + [f"{k}={v}" for k, v in extra.items()]) + "\n", encoding="utf-8")
        proc = run(["docker", "compose", *_f_args(files), "--env-file", str(env_file), "config", "--format", "json"], check=False)
        if proc.returncode == 0:
            return json.loads(proc.stdout)
        m = re.search(r"required variable (\w+) is missing", proc.stderr)
        if not m or m.group(1) in extra:
            raise RuntimeError(f"compose config failed for {files}: {proc.stderr[-400:]}")
        extra[m.group(1)] = "ci_inventory_placeholder_value_0123456789abcdef"
    raise RuntimeError("too many required variables")


def inspect_image(ref: str) -> dict[str, Any] | None:
    proc = run(["docker", "image", "inspect", ref], check=False)
    if proc.returncode != 0:
        return None
    d = json.loads(proc.stdout)[0]
    return {
        "image_id": d["Id"],
        "repo_digests": d.get("RepoDigests") or [],
        "architecture": d.get("Architecture"),
        "os": d.get("Os"),
        "created": d.get("Created"),
        "user": (d.get("Config") or {}).get("User") or "root(default)",
        "size_bytes": d.get("Size"),
    }


def trivy_run(args: list[str], cache: Path, out_dir: Path) -> subprocess.CompletedProcess[str]:
    return run(
        ["docker", "run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock",
         "-v", f"{cache}:/root/.cache/", "-v", f"{out_dir}:/out", TRIVY_IMAGE, *args],
        check=False, timeout=1800,
    )


def summarize_trivy(doc: dict[str, Any]) -> dict[str, Any]:
    counts = {s: 0 for s in SEVERITIES}
    fixed = {s: 0 for s in SEVERITIES}
    high_crit: list[dict[str, Any]] = []
    by_target: dict[str, int] = {}
    for res in doc.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            sev = v.get("Severity", "UNKNOWN")
            counts[sev] = counts.get(sev, 0) + 1
            has_fix = bool(v.get("FixedVersion"))
            if has_fix:
                fixed[sev] = fixed.get(sev, 0) + 1
            by_target[res.get("Target", "?")] = by_target.get(res.get("Target", "?"), 0) + 1
            if sev in ("CRITICAL", "HIGH"):
                high_crit.append({
                    "id": v.get("VulnerabilityID"), "severity": sev, "pkg": v.get("PkgName"),
                    "installed": v.get("InstalledVersion"), "fixed": v.get("FixedVersion") or None,
                    "target": res.get("Target"), "class": res.get("Class"), "title": (v.get("Title") or "")[:120],
                    "primary_url": v.get("PrimaryURL"),
                })
    return {"counts": counts, "fix_available": fixed, "high_or_critical": high_crit, "findings_by_target": by_target,
            "os": (doc.get("Metadata") or {}).get("OS")}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--pg-candidates", action="store_true", help="build+scan PostgreSQL 16 image candidates (Batch 7)")
    ap.add_argument("--skip-build", action="store_true")
    args = ap.parse_args()

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    cache = Path(tempfile.mkdtemp(prefix="trivy_cache_"))
    cache.chmod(0o777)
    tmp_root = Path(tempfile.mkdtemp(prefix="abbx_inv_"))
    sec_dir = tmp_root / "secrets"
    tls_dir = tmp_root / "tls"
    sec_dir.mkdir(parents=True, exist_ok=True)
    tls_dir.mkdir(parents=True, exist_ok=True)
    for sname in ("prometheus_internal_service_token", "prometheus_tenant_id"):
        (sec_dir / sname).write_text("ci_placeholder", encoding="utf-8")
    (tls_dir / "ca.pem").write_text("ci_placeholder", encoding="utf-8")
    env_file = tmp_root / "inventory.env"
    base_env = (ROOT / ".env.example").read_text(encoding="utf-8") if (ROOT / ".env.example").exists() else ""
    env_file.write_text(
        base_env
        + f"\nABB_SECRET_ROOT_HOST_PATH={sec_dir}\nABB_TLS_ROOT_HOST_PATH={tls_dir}\n",
        encoding="utf-8",
    )

    inventory: list[dict[str, Any]] = []   # one row per (compose_file, service)
    for cf, cfiles in COMPOSE_SETS.items():
        cfg = compose_config(cfiles, env_file)
        proj = cfg.get("name", "abb")
        for svc, spec in sorted((cfg.get("services") or {}).items()):
            build = spec.get("build")
            ref = spec.get("image") or f"{proj}-{svc}"
            inventory.append({
                "compose_file": cf, "service": svc, "image_ref": ref, "built_from_source": bool(build),
                "dockerfile": (build or {}).get("dockerfile") if isinstance(build, dict) else None,
                "profiles": spec.get("profiles") or [], "user": spec.get("user"),
                "read_only": bool(spec.get("read_only")), "cap_drop": spec.get("cap_drop") or [],
            })
        if not args.skip_build:
            bproc = run(["docker", "compose", *_f_args(cfiles), "--env-file", str(env_file), "build"], check=False, timeout=3000)
            if bproc.returncode != 0:
                print(f"WARNING: compose build for {cf} returned {bproc.returncode}: {bproc.stderr[-800:]}", file=sys.stderr, flush=True)
                raise RuntimeError(f"docker compose build failed for {cf}")
    for row in inventory:
        if not row["built_from_source"] and not args.skip_build:
            row["pull_returncode"] = run(["docker", "pull", "--quiet", row["image_ref"]], check=False, timeout=900).returncode
    for tag, (dockerfile, ctx) in EXTRA_DOCKERFILES.items():
        proc = run(["docker", "build", "-q", "-f", dockerfile, "-t", tag, ctx], check=False, timeout=1800)
        inventory.append({"compose_file": "(standalone Dockerfile)", "service": tag.split(":")[0], "image_ref": tag,
                          "built_from_source": True, "dockerfile": dockerfile, "profiles": [], "user": None,
                          "read_only": False, "cap_drop": [], "build_returncode": proc.returncode})

    candidates: dict[str, str] = {}
    if args.pg_candidates:
        for name, dockerfile_text in PG_CANDIDATES.items():
            tag = f"abbx-pg-candidate:{name}"
            proc = subprocess.run(["docker", "build", "-q", "-t", tag, "-"], input=dockerfile_text, text=True,
                                  capture_output=True, cwd=ROOT, timeout=1800)
            candidates[name] = tag if proc.returncode == 0 else ""
            inventory.append({"compose_file": "(PostgreSQL candidate evaluation)", "service": name, "image_ref": tag,
                              "built_from_source": True, "dockerfile": "inline", "profiles": ["candidate-not-in-release"],
                              "user": None, "read_only": False, "cap_drop": [], "build_returncode": proc.returncode})

    # Resolve & de-duplicate by image ID
    by_id: dict[str, dict[str, Any]] = {}
    for row in inventory:
        info = inspect_image(row["image_ref"])
        row["resolved"] = info
        if info:
            ent = by_id.setdefault(info["image_id"], {"image_id": info["image_id"], "refs": [], "services": [], **info})
            ent["refs"] = sorted(set(ent["refs"] + [row["image_ref"]]))
            ent["services"].append(f"{row['compose_file']}::{row['service']}")

    # Trivy version + DB metadata
    ver = trivy_run(["--version"], cache, out_dir).stdout
    scanner = {"image": TRIVY_IMAGE, "version_output": ver.strip()}

    scans: dict[str, dict[str, Any]] = {}
    trivy_db_flags = [
        "--db-repository", "ghcr.io/aquasecurity/trivy-db:2,public.ecr.aws/aquasecurity/trivy-db:2",
        "--java-db-repository", "ghcr.io/aquasecurity/trivy-java-db:1,public.ecr.aws/aquasecurity/trivy-java-db:1",
        "--timeout", "15m",
    ]
    for idx, (iid, ent) in enumerate(sorted(by_id.items())):
        label = re.sub(r"[^A-Za-z0-9_.-]+", "_", ent["refs"][0])[:60] + f"_{iid[7:19]}"
        t0 = time.time()
        pj = trivy_run(["image", "--scanners", "vuln", *trivy_db_flags, "--severity", ",".join(SEVERITIES), "--format", "json",
                        "--output", f"/out/{label}.trivy.json", iid], cache, out_dir)
        if pj.returncode != 0:
            time.sleep(5)
            pj = trivy_run(["image", "--scanners", "vuln", *trivy_db_flags, "--severity", ",".join(SEVERITIES), "--format", "json",
                            "--output", f"/out/{label}.trivy.json", iid], cache, out_dir)
        ps = trivy_run(["image", "--timeout", "15m", "--format", "cyclonedx", "--output", f"/out/{label}.cdx.json", iid], cache, out_dir)
        if ps.returncode != 0:
            time.sleep(5)
            ps = trivy_run(["image", "--timeout", "15m", "--format", "cyclonedx", "--output", f"/out/{label}.cdx.json", iid], cache, out_dir)
        jf, sf = out_dir / f"{label}.trivy.json", out_dir / f"{label}.cdx.json"
        entry: dict[str, Any] = {"label": label, "scan_returncode": pj.returncode, "sbom_returncode": ps.returncode,
                                 "scan_seconds": round(time.time() - t0, 1), "scan_report": jf.name if jf.exists() else None,
                                 "sbom": sf.name if sf.exists() else None}
        if pj.returncode != 0:
            entry["scan_stderr_tail"] = (pj.stderr or "")[-600:]
        if ps.returncode != 0:
            entry["sbom_stderr_tail"] = (ps.stderr or "")[-600:]
        if jf.exists():
            doc = json.loads(jf.read_text(encoding="utf-8"))
            entry["summary"] = summarize_trivy(doc)
        if sf.exists():
            cdx = json.loads(sf.read_text(encoding="utf-8"))
            comps = cdx.get("components") or []
            entry["sbom_component_count"] = len(comps)
            entry["sbom_component_types"] = sorted({c.get("type", "?") for c in comps})
        scans[iid] = entry
        print(f"[{idx + 1}/{len(by_id)}] {ent['refs'][0]} {iid[:19]} -> " + json.dumps((entry.get('summary') or {}).get('counts')), flush=True)

    # Coverage matrix
    matrix = []
    complete = True
    for row in inventory:
        info = row.get("resolved")
        iid = info["image_id"] if info else None
        sc = scans.get(iid) if iid else None
        ok = bool(sc and sc.get("scan_report") and sc.get("sbom") and sc["scan_returncode"] == 0 and sc["sbom_returncode"] == 0)
        in_release = "candidate-not-in-release" not in row["profiles"]
        if in_release and not ok:
            complete = False
        matrix.append({
            "compose_file": row["compose_file"], "service": row["service"], "image_ref": row["image_ref"],
            "image_id": iid, "repo_digests": (info or {}).get("repo_digests"),
            "runtime_user": row.get("user") or (info or {}).get("user"), "read_only_rootfs": row.get("read_only"),
            "cap_drop": row.get("cap_drop"), "release_scope": in_release,
            "scanned": bool(sc and sc.get("scan_report")), "sbom_generated": bool(sc and sc.get("sbom")),
            "counts": (sc or {}).get("summary", {}).get("counts"), "scan_label": (sc or {}).get("label"),
            "status": "COVERED" if ok else ("NOT_IN_RELEASE_SCOPE" if not in_release else "UNCOVERED"),
        })

    report = {
        "generated_by": "scripts/release_image_inventory_and_scan.py", "scanner": scanner,
        "unique_images_scanned": len(by_id), "inventory_rows": len(inventory),
        "coverage_complete": complete, "coverage_matrix": matrix,
        "unique_images": [{**{k: v for k, v in e.items()}, "scan": scans.get(i)} for i, e in sorted(by_id.items())],
        "pg_candidates": candidates,
    }
    (out_dir / "release-image-inventory-and-scan.json").write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")

    compact = {
        "scanner": scanner, "coverage_complete": complete, "unique_images_scanned": len(by_id),
        "matrix": [{k: m[k] for k in ("compose_file", "service", "image_ref", "status", "counts")} for m in matrix],
        "high_critical": {
            e["refs"][0]: (scans[i].get("summary") or {}).get("high_or_critical", [])
            for i, e in sorted(by_id.items()) if i in scans
        },
    }
    print("IMAGE_SCAN_REPORT_BEGIN")
    print(json.dumps(compact, indent=1, sort_keys=True))
    print("IMAGE_SCAN_REPORT_END")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
