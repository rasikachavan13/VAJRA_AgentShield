from datetime import datetime, timezone

import pytest

from backend.database.audit import AuditStore
from backend.database.db import Database
from backend.gateway import evaluate_request
from backend.scripts.seed_demo_activity import (
    REQUEST_ID_PREFIX,
    remove_activity,
    seed_activity,
)


def test_seed_is_idempotent_and_cleanup_preserves_existing_audit_records(tmp_path):
    database = Database(str(tmp_path / "seed-test.db"))
    audit_store = AuditStore(database)
    existing_request = {
        "agent_id": "real-agent",
        "session_id": "real-session",
        "tool_name": "calculator",
        "action": "calculate",
        "parameters": {"expression": "2+2"},
        "requested_resource": "calculator",
        "sensitivity": "low",
        "previous_actions": [],
    }
    existing_evaluation = evaluate_request(existing_request)
    existing_evaluation["timestamp"] = "2026-12-01T12:00:00+00:00"
    audit_store.save(existing_evaluation, existing_request)
    now = datetime(2026, 12, 31, 13, 30, tzinfo=timezone.utc)

    assert seed_activity(database, now) == 120
    assert seed_activity(database, now) == 120
    stats = audit_store.get_stats()
    assert stats["total_requests"] == 121
    assert stats["allowed"] == 73
    assert stats["blocked"] == 36
    assert stats["review"] == 12

    buckets = audit_store.activity(interval="hour", count=24, now=now)
    assert len(buckets) == 24
    assert all(bucket["allow"] + bucket["block"] + bucket["review"] > 0 for bucket in buckets)
    assert sum(bucket["allow"] for bucket in buckets) == 72
    assert sum(bucket["block"] for bucket in buckets) == 36
    assert sum(bucket["review"] for bucket in buckets) == 12

    with database.connection() as connection:
        demo_rows = connection.execute(
            "SELECT COUNT(*) FROM audit_logs WHERE request_id LIKE ?",
            (f"{REQUEST_ID_PREFIX}%",),
        ).fetchone()[0]
    assert demo_rows == 120

    assert remove_activity(database) == 120
    assert audit_store.get_stats()["total_requests"] == 1
    assert audit_store.list_logs()[0]["request_id"] == existing_evaluation["request_id"]


def test_seed_cleanup_refuses_unmarked_records_with_reserved_request_ids(tmp_path):
    database = Database(str(tmp_path / "seed-collision.db"))
    with database.connection() as connection:
        connection.execute(
            """
            INSERT INTO audit_logs (
                request_id, agent_id, session_id, tool_name, action,
                decision, risk_score, risk_level, triggered_policies,
                reason, timestamp
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                f"{REQUEST_ID_PREFIX}999",
                "ordinary-agent",
                "ordinary-session",
                "calculator",
                "calculate",
                "ALLOW",
                0,
                "LOW",
                "[]",
                "Not a synthetic record.",
                "2026-12-31T12:00:00+00:00",
            ),
        )

    with pytest.raises(RuntimeError, match="refusing to modify"):
        remove_activity(database)

    with database.connection() as connection:
        count = connection.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
    assert count == 1
