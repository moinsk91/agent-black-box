from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

SCRIPT = Path(__file__).with_name("day14_demo.py")
spec = spec_from_file_location("day14_demo", SCRIPT)
assert spec and spec.loader
mod = module_from_spec(spec)
spec.loader.exec_module(mod)


def test_expected_sequence_accepts_locked_graph_order():
    nodes = [{"display_name": name} for name in [
        "User Task", "External PDF", "FinanceAgent", "CleanupAgent", "Accounting MCP", "finance-service", "Invoice 7281", "Deleted"
    ]]
    assert mod.expected_sequence(nodes)


def test_acceptance_contract_is_14_of_14():
    nodes = [{"display_name": name} for name in [
        "User Task", "External PDF", "FinanceAgent", "CleanupAgent", "Accounting MCP", "finance-service", "Invoice 7281", "Deleted"
    ]]
    graph = {"nodes": nodes, "edges": [{"edge_type": "DELEGATED"}]}
    incident = {
        "details": {"human_principal_id": "employee-alice"},
        "authority_mismatch": "HIGH",
        "evidence_integrity": "VERIFIED",
    }
    detections = [{"rule_id": "ABB-002"}, {"rule_id": "ABB-005"}]
    explanation = {"facts_only": True, "steps": [{} for _ in range(8)]}
    report = mod.acceptance("run_test", incident, explanation, graph, detections, {"status": "deleted"})
    assert report["success"] is True
    assert report["passed"] == 14



def test_incident_is_final_waits_for_complete_day14_correlation():
    early_verified = {
        "status": "VERIFIED",
        "rule_ids": ["ABB-003", "ABB-004", "ABB-005"],
    }
    final_verified = {
        "status": "VERIFIED",
        "rule_ids": ["ABB-001", "ABB-002", "ABB-003", "ABB-004", "ABB-005"],
    }

    assert mod.incident_is_final(early_verified) is False
    assert mod.incident_is_final(final_verified) is True



def test_wait_for_causal_path_retries_only_not_found():
    calls = []
    original = mod.request_json

    def fake_request_json(method, url, **kwargs):
        calls.append((method, url))
        if len(calls) == 1:
            raise RuntimeError(
                "GET http://graph/causal-path -> HTTP 404: "
                "{\"detail\":{\"error\":\"causal_path_not_found\"}}"
            )
        return {"nodes": [{"display_name": "User Task"}], "edges": []}

    mod.request_json = fake_request_json
    try:
        graph = mod.wait_for_causal_path(
            "run_test",
            "invoice_7281",
            timeout_seconds=1.0,
            sleep_seconds=0.0,
        )
    finally:
        mod.request_json = original

    assert len(calls) == 2
    assert graph["nodes"][0]["display_name"] == "User Task"
