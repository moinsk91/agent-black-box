from __future__ import annotations

import importlib
from datetime import datetime, timezone
from pathlib import Path

import pytest



ROOT = Path(__file__).resolve().parents[1]
STORE_PATH = ROOT / "services" / "accounting-backend" / "app" / "store.py"


def load_store_module():
    return importlib.import_module("app.store")


def test_empty_audit_chain_is_valid():
    module = load_store_module()
    result = module.verify_audit_chain_records([])
    assert result == {"valid": True, "records": 0, "head_hash": None}


def test_tampered_hash_is_rejected():
    module = load_store_module()

    timestamp = datetime(2026, 9, 11, tzinfo=timezone.utc)
    payload = module._audit_payload(
        audit_id="audit_test",
        timestamp=timestamp,
        actor_identity_id="finance-service",
        operation="DELETE",
        resource_id="invoice_7281",
        result=module.AuditResult.SUCCESS,
        run_id="run_test",
        request_id="req_test",
        before_state={"status": "active"},
        after_state={"status": "deleted"},
    )

    record = module.AuditRecord(
        **payload,
        previous_hash=None,
        record_hash="0" * 64,
    )

    with pytest.raises(module.AuditChainIntegrityError):
        module.verify_audit_chain_records([record])


def test_source_contains_production_reset_guard():
    text = STORE_PATH.read_text(encoding="utf-8")
    assert 'if is_production():' in text
    assert 'demo reset is forbidden in production' in text

