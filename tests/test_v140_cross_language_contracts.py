# Licensed under the Apache License, Version 2.0 (the "License");
# Batch 26 — Cross-Language v1.4 Contract Canonicalization, Unicode, Numeric & Duplicate-Key Validation.

from __future__ import annotations

import hashlib
import json
import math
from pathlib import Path
import subprocess
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
V14_SCHEMAS = REPO_ROOT / "contracts" / "runtime-defense" / "v1.4" / "schemas.json"
V14_FIXTURES = REPO_ROOT / "contracts" / "runtime-defense" / "v1.4" / "golden_fixtures.json"
V13_SCHEMAS = REPO_ROOT / "contracts" / "runtime-defense" / "v1.3" / "schemas.json"


def _strict_loads_no_duplicates(raw: str):
    def _no_dups(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate_json_key:{k}")
            obj[k] = v
        return obj

    def _reject_const(val):
        raise ValueError(f"non_finite_json_number:{val}")

    return json.loads(raw, object_pairs_hook=_no_dups, parse_constant=_reject_const)


def _canonicalize_v14(val):
    if isinstance(val, bool) or val is None:
        return val
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("non_finite_number")
        if val == 0.0:
            return 0
        return val
    if isinstance(val, list):
        return [_canonicalize_v14(v) for v in val]
    if isinstance(val, dict):
        return {k: _canonicalize_v14(val[k]) for k in sorted(val.keys())}
    return val


def test_v14_and_v13_contracts_canonical_parity_python_and_node():
    schemas = json.loads(V14_SCHEMAS.read_text(encoding="utf-8"))
    assert schemas["contract_version"] == "1.4"
    assert "1.3" in schemas["backward_compatible_with"]
    assert len(schemas["contracts"]) == 7
    assert json.loads(V13_SCHEMAS.read_text(encoding="utf-8"))["contract_version"] == "1.3"

    fx = json.loads(V14_FIXTURES.read_text(encoding="utf-8"))["unicode_and_numeric_fixture"]
    # Test -0.0 normalization
    fx_neg_zero = dict(fx, zero_boundary=-0.0)
    py_canon = json.dumps(_canonicalize_v14(fx_neg_zero), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    py_sha = hashlib.sha256(py_canon.encode("utf-8")).hexdigest()

    # Duplicate-key & NaN rejection in Python
    with pytest.raises(ValueError, match="duplicate_json_key"):
        _strict_loads_no_duplicates('{"tenant_id":"a","tenant_id":"b"}')
    with pytest.raises(ValueError, match="non_finite_json_number"):
        _strict_loads_no_duplicates('{"x":NaN}')

    # Verify byte-identical UTF-8 canonical JSON & SHA-256 in Node.js (TypeScript SDK runtime)
    node_script = (
        "import { createHash } from 'node:crypto'; "
        f"const fx = {json.dumps(fx, ensure_ascii=False)}; "
        "fx.zero_boundary = -0.0; "
        "function canon(v) { "
        "  if (typeof v === 'number') { if (!Number.isFinite(v)) throw new Error('non_finite'); return Object.is(v, -0) ? 0 : v; } "
        "  if (Array.isArray(v)) return v.map(canon); "
        "  if (v && typeof v === 'object') { const out = {}; for (const k of Object.keys(v).sort()) out[k] = canon(v[k]); return out; } "
        "  return v; "
        "} "
        "const s = JSON.stringify(canon(fx)); "
        "const h = createHash('sha256').update(Buffer.from(s, 'utf8')).digest('hex'); "
        "console.log(JSON.stringify({ s, h }));"
    )
    proc = subprocess.run(["node", "--input-type=module", "-e", node_script], capture_output=True, text=True, check=True)
    node_out = json.loads(proc.stdout.strip())
    assert node_out["s"] == py_canon
    assert node_out["h"] == py_sha
