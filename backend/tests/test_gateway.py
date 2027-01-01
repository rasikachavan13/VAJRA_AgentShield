import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.database.db import Database
from backend.database.audit import AuditStore
import backend.main as main
from backend.tests.auth_helpers import override_admin_auth


@pytest.fixture
def isolated_app():
    temporary_directory = tempfile.TemporaryDirectory()
    database_path = str(Path(temporary_directory.name) / "test.db")
    main.database = Database(database_path)
    main.audit_store = AuditStore(main.database)
    restore_auth = override_admin_auth(main.app)
    client = TestClient(main.app)
    yield client, main.audit_store, database_path
    restore_auth()
    temporary_directory.cleanup()


def safe_request(**overrides):
    payload = {
        "agent_id": "agent-1",
        "session_id": "session-1",
        "tool_name": "calculator",
        "action": "calculate",
        "parameters": {"expression": "2+2"},
        "requested_resource": "calculator",
        "sensitivity": "low",
        "previous_actions": [],
    }
    payload.update(overrides)
    return payload


@pytest.mark.parametrize(
    "origin",
    [
        "http://localhost:8081",
        "http://127.0.0.1:8081",
        "http://10.192.240.172:8081",
    ],
)
def test_cors_preflight_allows_dashboard_origins(isolated_app, origin):
    client, _, _ = isolated_app

    response = client.options(
        "/health",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization, content-type",
        },
    )

    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == origin
    assert "access-control-allow-credentials" not in response.headers
    assert "GET" in response.headers["access-control-allow-methods"]
    assert "POST" in response.headers["access-control-allow-methods"]
    assert "content-type" in response.headers["access-control-allow-headers"].lower()
    assert "authorization" in response.headers["access-control-allow-headers"].lower()


@pytest.mark.parametrize(
    "origin",
    [
        "http://localhost",
        "http://127.0.0.1",
        "http://127.0.0.1:8000",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
)
def test_cors_preflight_rejects_non_dashboard_origins(isolated_app, origin):
    client, _, _ = isolated_app

    response = client.options(
        "/health",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "GET",
        },
    )

    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


def test_authorized_tool_allow(isolated_app):
    client, _, _ = isolated_app
    response = client.post("/gateway/evaluate", json=safe_request())
    assert response.status_code == 200
    assert response.json()["decision"] == "ALLOW"


def test_unauthorized_tool_block(isolated_app):
    client, _, _ = isolated_app
    response = client.post(
        "/gateway/evaluate",
        json=safe_request(tool_name="unknown_shell"),
    )
    assert response.json()["decision"] == "BLOCK"
    assert "TOOL-001" in response.json()["triggered_policies"]


def test_unsafe_action_sequence_block(isolated_app):
    client, _, _ = isolated_app
    response = client.post(
        "/gateway/evaluate",
        json=safe_request(
            tool_name="file_reader",
            action="external_transfer",
            previous_actions=["read_sensitive_data"],
            sensitivity="high",
        ),
    )
    body = response.json()
    assert body["decision"] == "BLOCK"
    assert "FLOW-001" in body["triggered_policies"]
    assert "sensitive data" in body["reason"].lower()


def test_sensitive_operation_review(isolated_app):
    client, _, _ = isolated_app
    response = client.post(
        "/gateway/evaluate",
        json=safe_request(
            tool_name="database_query",
            action="delete",
            sensitivity="high",
        ),
    )
    body = response.json()
    assert body["decision"] == "REVIEW"
    assert "REVIEW-001" in body["triggered_policies"]


def test_normal_request_low_risk(isolated_app):
    client, _, _ = isolated_app
    body = client.post("/gateway/evaluate", json=safe_request()).json()
    assert body["risk_score"] == 0
    assert body["risk_level"] == "LOW"


def test_high_risk_request_high_risk(isolated_app):
    client, _, _ = isolated_app
    body = client.post(
        "/gateway/evaluate",
        json=safe_request(
            tool_name="unknown_tool",
            action="execute_shell",
            sensitivity="high",
        ),
    ).json()
    assert body["decision"] == "BLOCK"
    assert body["risk_level"] == "HIGH"
    assert body["risk_score"] >= 70


def test_audit_record_saved(isolated_app):
    client, _, _ = isolated_app
    body = client.post("/gateway/evaluate", json=safe_request()).json()
    logs = client.get("/audit/logs").json()
    assert len(logs) == 1
    assert logs[0]["request_id"] == body["request_id"]


def test_audit_logs_filters(isolated_app):
    client, _, _ = isolated_app
    client.post("/gateway/evaluate", json=safe_request(agent_id="agent-a"))
    client.post(
        "/gateway/evaluate",
        json=safe_request(agent_id="agent-b", tool_name="unknown"),
    )
    response = client.get("/audit/logs", params={"agent_id": "agent-a"})
    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["agent_id"] == "agent-a"


def test_invalid_request_validation_error(isolated_app):
    client, _, _ = isolated_app
    response = client.post("/gateway/evaluate", json={"agent_id": ""})
    assert response.status_code == 422


def test_database_persistence(isolated_app):
    client, _, database_path = isolated_app
    client.post("/gateway/evaluate", json=safe_request())

    reopened = AuditStore(Database(database_path))
    logs = reopened.list_logs()
    assert len(logs) == 1


@pytest.mark.parametrize(
    ("payload", "expected_decision", "expected_policy"),
    [
        (safe_request(), "ALLOW", None),
        (safe_request(tool_name="unknown_shell"), "BLOCK", "TOOL-001"),
        (
            safe_request(
                tool_name="database_query",
                action="delete",
                sensitivity="high",
            ),
            "REVIEW",
            "REVIEW-001",
        ),
    ],
)
def test_all_decisions_are_audited(
    isolated_app,
    payload,
    expected_decision,
    expected_policy,
):
    client, _, _ = isolated_app
    response = client.post("/gateway/evaluate", json=payload)
    body = response.json()

    assert response.status_code == 200
    assert body["decision"] == expected_decision
    if expected_policy:
        assert expected_policy in body["triggered_policies"]

    logs = client.get("/audit/logs").json()
    assert len(logs) == 1
    assert logs[0]["request_id"] == body["request_id"]
    assert logs[0]["decision"] == expected_decision


def test_audit_activity_returns_zero_filled_chronological_buckets(isolated_app):
    client, _, _ = isolated_app

    response = client.get(
        "/audit/activity",
        params={"interval": "day", "count": 3},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["interval"] == "day"
    assert body["timezone"] == "UTC"
    starts = [
        datetime.fromisoformat(bucket["start"].replace("Z", "+00:00"))
        for bucket in body["buckets"]
    ]
    assert len(starts) == 3
    assert starts == sorted(starts)
    assert all(start.utcoffset() == timezone.utc.utcoffset(start) for start in starts)
    assert all(
        bucket["allow"] == bucket["block"] == bucket["review"] == 0
        for bucket in body["buckets"]
    )


def test_audit_activity_counts_all_gateway_decisions(isolated_app):
    client, _, _ = isolated_app
    requests = [
        safe_request(),
        safe_request(tool_name="unknown_shell"),
        safe_request(
            tool_name="database_query",
            action="delete",
            sensitivity="high",
        ),
    ]
    for payload in requests:
        assert client.post("/gateway/evaluate", json=payload).status_code == 200

    response = client.get(
        "/audit/activity",
        params={"interval": "hour", "count": 4},
    )

    assert response.status_code == 200
    buckets = response.json()["buckets"]
    assert len(buckets) == 4
    assert [bucket["start"] for bucket in buckets] == sorted(
        bucket["start"] for bucket in buckets
    )
    assert sum(bucket["allow"] for bucket in buckets) == 1
    assert sum(bucket["block"] for bucket in buckets) == 1
    assert sum(bucket["review"] for bucket in buckets) == 1
    assert any(
        bucket["allow"] == bucket["block"] == bucket["review"] == 0
        for bucket in buckets
    )


def test_audit_activity_buckets_offset_timestamps_in_utc(isolated_app):
    _, store, _ = isolated_app
    with store.database.connection() as connection:
        connection.execute(
            """
            INSERT INTO audit_logs (
                request_id, agent_id, session_id, tool_name, action,
                decision, risk_score, risk_level, triggered_policies,
                reason, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "offset-timestamp",
                "agent-1",
                "session-1",
                "calculator",
                "calculate",
                "ALLOW",
                0,
                "LOW",
                "[]",
                "test",
                "2026-06-01T00:30:00+02:00",
            ),
        )

    buckets = store.activity(
        interval="day",
        count=2,
        now=datetime(2026, 6, 1, 1, 0, tzinfo=timezone.utc),
    )

    assert [bucket["start"] for bucket in buckets] == [
        "2026-05-31T00:00:00Z",
        "2026-06-01T00:00:00Z",
    ]
    assert buckets[0]["allow"] == 1
    assert buckets[1]["allow"] == 0


@pytest.mark.parametrize(
    ("payload"),
    [
        safe_request(),
        safe_request(tool_name="unknown_shell"),
        safe_request(
            tool_name="database_query",
            action="delete",
            sensitivity="high",
        ),
        safe_request(
            tool_name="file_reader",
            action="external_transfer",
            previous_actions=["read_sensitive_data"],
        ),
    ],
)
def test_risk_score_is_deterministic_and_bounded(isolated_app, payload):
    client, _, _ = isolated_app
    first = client.post("/gateway/evaluate", json=payload).json()
    second = client.post("/gateway/evaluate", json=payload).json()

    assert first["risk_score"] == second["risk_score"]
    assert 0 <= first["risk_score"] <= 100
    assert first["risk_level"] in {"LOW", "MEDIUM", "HIGH"}

    expected_level = (
        "LOW"
        if first["risk_score"] < 30
        else "MEDIUM"
        if first["risk_score"] < 70
        else "HIGH"
    )
    assert first["risk_level"] == expected_level


def test_review_response_never_indicates_execution(isolated_app):
    client, _, _ = isolated_app
    body = client.post(
        "/gateway/evaluate",
        json=safe_request(
            tool_name="database_query",
            action="deploy",
            sensitivity="high",
            parameters={"target": "production"},
        ),
    ).json()

    assert body["decision"] == "REVIEW"
    assert "REVIEW-001" in body["triggered_policies"]
    assert "executed" not in body
    assert "execution_result" not in body
    assert "approval_token" not in body


def test_audit_stats_represent_all_decisions(isolated_app):
    client, _, _ = isolated_app
    client.post("/gateway/evaluate", json=safe_request())
    client.post("/gateway/evaluate", json=safe_request(tool_name="unknown_shell"))
    client.post(
        "/gateway/evaluate",
        json=safe_request(
            tool_name="database_query",
            action="delete",
            sensitivity="high",
        ),
    )

    stats = client.get("/audit/stats").json()
    assert stats["total_requests"] == 3
    assert stats["allowed"] == 1
    assert stats["blocked"] == 1
    assert stats["review"] == 1
