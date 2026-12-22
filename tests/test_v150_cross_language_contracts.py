# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0

"""Cross-Language v1.5.0 Swarm Contract Serialization & Fingerprint Parity Tests (Batch 29)."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
SDK_PY_SRC = REPO_ROOT / "sdks" / "python" / "src"
if str(SDK_PY_SRC) not in sys.path:
    sys.path.insert(0, str(SDK_PY_SRC))

from abbx_runtime_defense import (
    SWARM_CONTRACT_VERSION,
    build_swarm_contract_reference,
    canonicalize_json_string,
    compute_action_fingerprint_sha256,
)
from packages.runtime_defense import (
    SwarmContractError,
    canonical_json_str,
    canonical_sha256,
    parse_json_reject_duplicate_keys,
)


def test_python_sdk_v030_swarm_contract_references():
    ref = build_swarm_contract_reference(
        contract_kind="containment_plan_ref",
        tenant_id="tenant_alpha",
        run_id="run_150",
        session_id="sess_150",
        agent_id="agent_1",
        reference_id="swp2_001",
    )
    assert ref["contract_version"] == SWARM_CONTRACT_VERSION == "1.5.0"
    assert ref["sdk_privileged_containment_auth_permitted"] is False
    # Canonical parity between core runtime_defense and python SDK
    assert canonical_json_str(ref) == canonicalize_json_string(ref)


def test_unicode_numeric_boundaries_and_duplicate_keys():
    payload = {
        "contract_version": "1.5.0",
        "tenant_id": "tenant_α_日本語",
        "count": 0,
        "neg_zero": -0.0,
        "max_safe_int": 9007199254740991,
        "nested": {"z": True, "a": [1, 2.5, None, "🛡️"]},
    }
    canon = canonical_json_str(payload)
    assert '"neg_zero":0' in canon
    assert '"tenant_id":"tenant_α_日本語"' in canon

    with pytest.raises(SwarmContractError):
        canonical_json_str({"bad": 9007199254740992})
    with pytest.raises(SwarmContractError):
        parse_json_reject_duplicate_keys('{"tenant_id":"a","tenant_id":"b"}')


def test_cross_language_python_typescript_v150_fingerprint_parity():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    ts_dist = REPO_ROOT / "sdks" / "typescript" / "dist" / "index.js"
    if not ts_dist.exists():
        pytest.skip("TypeScript SDK dist/index.js not built")

    sample = {
        "contract_version": "1.5.0",
        "tenant_id": "tenant_alpha_Ω",
        "run_id": "run_parity_150",
        "session_id": "sess_150",
        "agent_id": "agent_alpha_1",
        "resource_id": "invoice_7281",
        "validated_parameters": {"amount": 4200, "currency": "USD", "note": "café"},
    }
    py_canon = canonical_json_str(sample)
    py_sha = canonical_sha256(sample)

    script = (
        f"import * as sdk from {json.dumps(ts_dist.as_uri())};"
        f"import crypto from 'node:crypto';"
        f"const obj = {json.dumps(sample)};"
        f"const c = sdk.canonicalizeJsonString(obj);"
        f"const h = crypto.createHash('sha256').update(c, 'utf8').digest('hex');"
        f"console.log(JSON.stringify({{canon: c, sha256: h}}));"
    )
    proc = subprocess.run([node, "--input-type=module", "-e", script], capture_output=True, text=True, check=True)
    ts_out = json.loads(proc.stdout.strip())
    assert ts_out["canon"] == py_canon
    assert ts_out["sha256"] == py_sha
