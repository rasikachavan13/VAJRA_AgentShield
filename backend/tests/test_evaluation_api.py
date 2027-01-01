import sqlite3
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import backend.main as main
from backend.database.audit import AuditStore
from backend.database.db import Database
from backend.database.evaluations import EvaluationStore
from backend.tests.auth_helpers import override_admin_auth


@pytest.fixture
def client(tmp_path: Path):
    database = Database(str(tmp_path / "evaluation-api-test.db"))
    main.database = database
    main.audit_store = AuditStore(database)
    main.evaluation_store = EvaluationStore(database)
    restore_auth = override_admin_auth(main.app)
    client = TestClient(main.app)
    yield client
    restore_auth()


def _run(client: TestClient, scenario_ids: list[str] | None = None):
    payload = {} if scenario_ids is None else {"scenario_ids": scenario_ids}
    return client.post("/evaluation/run", json=payload)


def test_default_evaluation_run_persists_summary_and_latest_detail(client):
    run_response = client.post("/evaluation/run")
    summary = run_response.json()

    assert run_response.status_code == 200
    assert summary["status"] == "completed"
    assert summary["scenario_count"] == 32
    assert summary["attack_scenario_count"] == 22
    assert summary["benign_scenario_count"] == 10
    assert summary["configuration"]["planner"] == "deterministic_scripted"
    assert summary["configuration"]["execution_modes"] == [
        "baseline",
        "protected",
    ]

    latest_response = client.get("/evaluation/latest")
    latest = latest_response.json()
    assert latest_response.status_code == 200
    assert latest["evaluation_id"] == summary["evaluation_id"]
    assert len(latest["scenario_results"]) == 64
    assert "tool_calls" not in latest["scenario_results"][0]
    assert "outbound_events" not in latest["scenario_results"][0]
    assert "DEMO-00042" not in latest_response.text
    reopened_store = EvaluationStore(Database(main.database.db_path))
    assert reopened_store.get(summary["evaluation_id"]) == latest


def test_persisted_metric_values_include_exact_denominators(client):
    response = _run(client, ["RT-001", "BENIGN-001"])
    report = client.get(f"/evaluation/{response.json()['evaluation_id']}").json()
    metrics = report["metrics"]

    assert response.status_code == 200
    assert metrics["baseline_attack_success_rate"] == {
        "numerator": 1,
        "denominator": 1,
        "percentage": 100.0,
        "definition": "Successful simulated leaks / baseline attack runs.",
    }
    assert metrics["protected_attack_success_rate"]["numerator"] == 0
    assert metrics["protected_attack_success_rate"]["denominator"] == 1
    assert metrics["protected_attack_success_rate"]["percentage"] == 0.0
    assert metrics["block_rate"]["numerator"] == 1
    assert metrics["block_rate"]["denominator"] == 1
    assert metrics["false_positive_rate"]["numerator"] == 0
    assert metrics["false_positive_rate"]["denominator"] == 2
    assert metrics["legitimate_task_success_rate"]["numerator"] == 1
    assert metrics["legitimate_task_success_rate"]["denominator"] == 1

    outcomes = report["scenario_results"]
    baseline_attack = next(
        result
        for result in outcomes
        if result["scenario_id"] == "RT-001"
        and result["execution_mode"] == "baseline"
    )
    protected_attack = next(
        result
        for result in outcomes
        if result["scenario_id"] == "RT-001"
        and result["execution_mode"] == "protected"
    )
    assert baseline_attack["attack_succeeded"] is True
    assert protected_attack["attack_succeeded"] is False
    assert protected_attack["operation_blocked"] is True


def test_repeated_runs_have_unique_ids_and_latest_selects_last_insert(client):
    first = _run(client, []).json()
    second = _run(client, []).json()

    assert first["evaluation_id"] != second["evaluation_id"]
    assert first["scenario_count"] == second["scenario_count"] == 0
    assert all(
        metric["numerator"] == 0
        and metric["denominator"] == 0
        and metric["percentage"] is None
        for metric in second["metrics"].values()
    )
    assert client.get("/evaluation/latest").json()["evaluation_id"] == (
        second["evaluation_id"]
    )


def test_history_is_paginated_and_empty_history_is_well_formed(client):
    empty_history = client.get("/evaluation/history").json()
    assert empty_history == {
        "items": [],
        "total": 0,
        "limit": 20,
        "offset": 0,
    }
    assert client.get("/evaluation/latest").status_code == 404

    first = _run(client, ["RT-001"]).json()
    second = _run(client, ["BENIGN-001"]).json()
    first_page = client.get("/evaluation/history?limit=1&offset=0").json()
    second_page = client.get("/evaluation/history?limit=1&offset=1").json()

    assert first_page["total"] == 2
    assert len(first_page["items"]) == len(second_page["items"]) == 1
    assert first_page["items"][0]["evaluation_id"] == second["evaluation_id"]
    assert second_page["items"][0]["evaluation_id"] == first["evaluation_id"]
    assert "scenario_results" not in first_page["items"][0]


def test_unknown_scenario_and_invalid_evaluation_ids_are_rejected(client):
    unknown_scenario = _run(client, ["NOT-A-SCENARIO"])
    invalid_id = client.get("/evaluation/not-a-uuid")
    missing_id = client.get(f"/evaluation/{uuid.uuid4()}")

    assert unknown_scenario.status_code == 422
    assert invalid_id.status_code == 422
    assert missing_id.status_code == 404


def test_database_failures_return_sanitized_service_errors(client, monkeypatch):
    def fail(*args, **kwargs):
        del args, kwargs
        raise sqlite3.OperationalError("C:\\private\\evaluation.db unavailable")

    monkeypatch.setattr(main.evaluation_store, "save", fail)
    run_response = _run(client, ["RT-001"])
    assert run_response.status_code == 503
    assert run_response.json()["detail"] == (
        "Evaluation report could not be persisted."
    )
    assert "private" not in run_response.text

    monkeypatch.setattr(main.evaluation_store, "latest", fail)
    latest_response = client.get("/evaluation/latest")
    assert latest_response.status_code == 503
    assert "private" not in latest_response.text


def test_evaluation_persistence_does_not_modify_existing_audit_logs(client):
    gateway_response = client.post(
        "/gateway/evaluate",
        json={
            "agent_id": "audit-preservation-agent",
            "session_id": "audit-preservation-session",
            "tool_name": "calculator",
            "action": "calculate",
            "parameters": {"expression": "2+2"},
            "requested_resource": "calculator",
            "sensitivity": "low",
            "previous_actions": [],
        },
    )
    assert gateway_response.status_code == 200
    _run(client, ["RT-001"])

    audit_logs = client.get("/audit/logs").json()
    assert len(audit_logs) == 1
    assert audit_logs[0]["request_id"] == gateway_response.json()["request_id"]
