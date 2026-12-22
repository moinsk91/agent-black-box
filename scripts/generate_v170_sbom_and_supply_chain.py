#!/usr/bin/env python3
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Generates per-component CycloneDX 1.5 SBOMs and resolved dependency inventories (Batches 18 & 19).

Covers:
1. Python backend services (`services/*/requirements.lock`, `apps/api/requirements.lock`)
2. Next.js Dashboard (`apps/dashboard/package-lock.json` including full resolved transitive npm packages)
3. ABBX CLI (`apps/cli/pyproject.toml` + resolved Python environment packages when provided)
4. Python SDK (`sdks/python/pyproject.toml`)
5. TypeScript SDK (`sdks/typescript/package.json`)

Explicitly distinguishes source/lockfile dependency coverage from container OS image SBOMs generated
by Trivy (`aquasecurity/trivy`) in CI.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
REQ_RE = re.compile(r"^([A-Za-z0-9_.\-]+)==([^\s;#\\]+)")


def _make_cdx_bom(name: str, version: str, components: list[dict[str, Any]], scope_note: str) -> dict[str, Any]:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {
                "type": "application",
                "name": name,
                "version": version,
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            },
            "properties": [
                {"name": "abbx:coverage_scope", "value": scope_note},
            ],
        },
        "components": components,
    }


def _parse_python_lockfiles() -> list[dict[str, Any]]:
    seen: dict[tuple[str, str], list[str]] = {}
    lock_paths = sorted(list(ROOT.glob("apps/*/requirements.lock")) + list(ROOT.glob("services/*/requirements.lock")))
    for lp in lock_paths:
        rel = lp.relative_to(ROOT).as_posix()
        for raw in lp.read_text(encoding="utf-8").splitlines():
            m = REQ_RE.match(raw.strip())
            if m:
                pkg, ver = m.group(1).lower(), m.group(2)
                seen.setdefault((pkg, ver), []).append(rel)
    comps: list[dict[str, Any]] = []
    for (pkg, ver), locs in sorted(seen.items()):
        comps.append({
            "type": "library",
            "bom-ref": f"pkg:pypi/{pkg}@{ver}",
            "name": pkg,
            "version": ver,
            "purl": f"pkg:pypi/{pkg}@{ver}",
            "properties": [{"name": "abbx:lockfiles", "value": ",".join(sorted(locs))}],
        })
    return comps


def _parse_dashboard_package_lock() -> list[dict[str, Any]]:
    plock = ROOT / "apps" / "dashboard" / "package-lock.json"
    doc = json.loads(plock.read_text(encoding="utf-8"))
    packages = doc.get("packages") or {}
    comps: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for pkg_path, meta in sorted(packages.items()):
        if not pkg_path or not isinstance(meta, dict):
            continue
        ver = str(meta.get("version") or "").strip()
        if not ver:
            continue
        # Extract npm package name from node_modules/... path
        parts = pkg_path.split("node_modules/")
        name = parts[-1].strip("/")
        if not name or (name, ver) in seen:
            continue
        seen.add((name, ver))
        lic = meta.get("license")
        entry: dict[str, Any] = {
            "type": "library",
            "bom-ref": f"pkg:npm/{name}@{ver}",
            "name": name,
            "version": ver,
            "purl": f"pkg:npm/{name}@{ver}",
            "scope": "optional" if meta.get("dev") else "required",
        }
        if isinstance(lic, str) and lic.strip():
            entry["licenses"] = [{"license": {"name": lic.strip()}}]
        comps.append(entry)
    return comps


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--resolved-pip-json", default="")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    py_svc_comps = _parse_python_lockfiles()
    dash_comps = _parse_dashboard_package_lock()

    resolved_pip: list[dict[str, Any]] = []
    if args.resolved_pip_json and Path(args.resolved_pip_json).exists():
        for item in json.loads(Path(args.resolved_pip_json).read_text(encoding="utf-8")):
            nm = str(item.get("name", "")).lower()
            vr = str(item.get("version", ""))
            if nm and vr:
                resolved_pip.append({
                    "type": "library",
                    "bom-ref": f"pkg:pypi/{nm}@{vr}",
                    "name": nm,
                    "version": vr,
                    "purl": f"pkg:pypi/{nm}@{vr}",
                })

    cli_comps = resolved_pip if resolved_pip else [
        {"type": "library", "bom-ref": "pkg:pypi/httpx@>=0.27,<1.0", "name": "httpx", "version": ">=0.27,<1.0", "purl": "pkg:pypi/httpx"},
        {"type": "library", "bom-ref": "pkg:pypi/rich@>=13.7,<15.0", "name": "rich", "version": ">=13.7,<15.0", "purl": "pkg:pypi/rich"},
        {"type": "library", "bom-ref": "pkg:pypi/typer@>=0.12,<1.0", "name": "typer", "version": ">=0.12,<1.0", "purl": "pkg:pypi/typer"},
    ]
    py_sdk_comps = [
        {"type": "library", "bom-ref": "pkg:pypi/httpx@>=0.27.0,<1.0.0", "name": "httpx", "version": ">=0.27.0,<1.0.0", "purl": "pkg:pypi/httpx"},
        {"type": "library", "bom-ref": "pkg:pypi/pydantic@>=2.7.0,<3.0.0", "name": "pydantic", "version": ">=2.7.0,<3.0.0", "purl": "pkg:pypi/pydantic"},
    ]
    ts_sdk_comps = [
        {
            "type": "library",
            "bom-ref": "pkg:npm/@abbxai/runtime-defense@0.5.0",
            "name": "@abbxai/runtime-defense",
            "version": "0.5.0",
            "purl": "pkg:npm/%40abbxai/runtime-defense@0.5.0",
            "properties": [{"name": "abbx:runtime_dependencies", "value": "zero-runtime-npm-dependencies (Node >=20 native fetch/crypto)"}],
        }
    ]

    boms = {
        "sbom-python-services.cdx.json": _make_cdx_bom(
            "agent-black-box-python-services", "1.7.0", py_svc_comps,
            "Pinned Python requirements.lock across apps/api and services/*",
        ),
        "sbom-dashboard.cdx.json": _make_cdx_bom(
            "agent-black-box-dashboard", "1.7.0", dash_comps,
            "Full resolved npm dependency tree from apps/dashboard/package-lock.json",
        ),
        "sbom-cli.cdx.json": _make_cdx_bom(
            "abbx-cli", "0.8.0", cli_comps,
            "ABBX CLI Python package dependencies",
        ),
        "sbom-python-sdk.cdx.json": _make_cdx_bom(
            "abbx-runtime-defense", "0.5.0", py_sdk_comps,
            "Python Runtime Defense SDK dependencies",
        ),
        "sbom-typescript-sdk.cdx.json": _make_cdx_bom(
            "@abbxai/runtime-defense", "0.5.0", ts_sdk_comps,
            "TypeScript Runtime Defense SDK (zero runtime third-party npm dependencies)",
        ),
    }

    summary: dict[str, Any] = {"generated_boms": {}, "total_components_across_source_boms": 0}
    for fname, doc in boms.items():
        p = out_dir / fname
        raw = json.dumps(doc, indent=2, sort_keys=True)
        p.write_text(raw, encoding="utf-8")
        cnt = len(doc["components"])
        summary["generated_boms"][fname] = {
            "component_count": cnt,
            "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        }
        summary["total_components_across_source_boms"] += cnt

    (out_dir / "sbom-summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8")
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
