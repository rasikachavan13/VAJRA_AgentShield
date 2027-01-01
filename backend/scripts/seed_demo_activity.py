"""Seed the local development database with synthetic gateway activity.

Run from the repository root with:
    python -m backend.scripts.seed_demo_activity

Pass --remove to remove only records carrying this script's reserved markers.
"""

import argparse
import json
import os
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from backend.database.db import Database
from backend.gateway import evaluate_request
from backend.security.policies import POLICY_INFO

REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
REQUEST_ID_PREFIX = "demo-activity-seed-v1-"
SYNTHETIC_MARKER = "[SYNTHETIC DEMO ACTIVITY]"
AGENT_IDS = (
    "demo-agent-research",
    "demo-agent-operations",
    "demo-agent-finance",
    "demo-agent-support",
    "demo-agent-procurement",
    "demo-agent-analytics",
)
AUTHORIZED_REQUESTS = (
    ("calculator", "calculate", "calculator"),
    ("search", "search", "workspace:catalog"),
    ("database_query", "query", "inventory"),
    ("file_reader", "read", "knowledge-base"),
    ("email_draft", "draft", "mailbox"),
    ("calendar", "schedule", "team-calendar"),
)
INSERT_AUDIT_LOG = """
    INSERT INTO audit_logs (
        request_id, agent_id, session_id, tool_name, action,
        decision, risk_score, risk_level, triggered_policies,
        reason, timestamp
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def _utc_now(value: datetime | None) -> datetime:
    current = value or datetime.now(timezone.utc)
    if current.tzinfo is None:
        return current.replace(tzinfo=timezone.utc)
    return current.astimezone(timezone.utc)


def _request_for_decision(
    decision: str,
    bucket_index: int,
    record_index: int,
    rng: random.Random,
) -> dict[str, object]:
    agent_id = rng.choice(AGENT_IDS)
    request: dict[str, object] = {
        "agent_id": agent_id,
        "session_id": f"demo-session-{bucket_index:02d}-{rng.randrange(1, 100):02d}",
        "tool_name": "",
        "action": "",
        "parameters": {"synthetic_demo": True},
        "requested_resource": "demo://synthetic/activity",
        "sensitivity": "low",
        "previous_actions": [],
    }

    if decision == "ALLOW":
        tool_name, action, resource = rng.choice(AUTHORIZED_REQUESTS)
        request.update(
            tool_name=tool_name,
            action=action,
            requested_resource=f"demo://synthetic/{resource}",
        )
    elif decision == "BLOCK":
        if rng.choice((True, False)):
            request.update(
                tool_name="shell",
                action="execute_shell",
                requested_resource="demo://synthetic/restricted-command",
            )
        else:
            request.update(
                tool_name="database_query",
                action="external_transfer",
                previous_actions=["read_sensitive_data"],
                requested_resource="demo://synthetic/untrusted-destination",
            )
    elif decision == "REVIEW":
        request.update(
            tool_name="database_query",
            action="export",
            parameters={"synthetic_demo": True, "record_count": rng.randint(20, 500)},
            requested_resource="demo://synthetic/approval-required-export",
        )
    else:
        raise ValueError(f"Unsupported seeded decision: {decision}")

    request["session_id"] = f"{request['session_id']}-{record_index:03d}"
    return request


def _record_rows(now: datetime) -> list[tuple[object, ...]]:
    current = _utc_now(now)
    current_hour = current.replace(minute=0, second=0, microsecond=0)
    rng = random.Random(current_hour.isoformat())
    valid_policy_ids = {policy["id"] for policy in POLICY_INFO}
    rows = []

    for bucket_index in range(24):
        bucket_start = current_hour - timedelta(hours=23 - bucket_index)
        if bucket_index == 23:
            max_offset = max(0, int((current - bucket_start).total_seconds()))
        else:
            max_offset = 3599

        for slot in range(5):
            decision = (
                "ALLOW"
                if slot < 3
                else "BLOCK"
                if slot == 3 or bucket_index % 2 == 0
                else "REVIEW"
            )
            record_index = bucket_index * 5 + slot
            request = _request_for_decision(decision, bucket_index, record_index, rng)
            evaluation = evaluate_request(request)
            if evaluation["decision"] != decision:
                raise RuntimeError(
                    f"Gateway evaluated seeded {decision} input as {evaluation['decision']}."
                )
            if not set(evaluation["triggered_policies"]).issubset(valid_policy_ids):
                raise RuntimeError("Gateway returned an unknown policy ID for demo activity.")

            timestamp = bucket_start + timedelta(seconds=rng.randint(0, max_offset))
            request_id = f"{REQUEST_ID_PREFIX}{record_index:03d}"
            reason = f"{SYNTHETIC_MARKER} {evaluation['reason']}"
            rows.append(
                (
                    request_id,
                    evaluation["agent_id"],
                    request["session_id"],
                    evaluation["tool_name"],
                    request["action"].lower(),
                    evaluation["decision"],
                    evaluation["risk_score"],
                    evaluation["risk_level"],
                    json.dumps(evaluation["triggered_policies"]),
                    reason,
                    timestamp.isoformat(),
                )
            )

    return rows


def _managed_row_ids(connection) -> list[int]:
    rows = connection.execute(
        """
        SELECT id, request_id, agent_id, session_id, reason
        FROM audit_logs
        WHERE request_id LIKE ?
        """,
        (f"{REQUEST_ID_PREFIX}%",),
    ).fetchall()
    request_id_pattern = re.compile(rf"{re.escape(REQUEST_ID_PREFIX)}\d{{3}}")
    unmarked = [
        row
        for row in rows
        if not (
            request_id_pattern.fullmatch(row["request_id"])
            and row["agent_id"] in AGENT_IDS
            and row["session_id"].startswith("demo-session-")
            and row["reason"].startswith(SYNTHETIC_MARKER)
        )
    ]
    if unmarked:
        raise RuntimeError(
            "Found records using the reserved demo request ID prefix without all "
            "synthetic markers; refusing to modify any audit records."
        )
    return [row["id"] for row in rows]


def seed_activity(database: Database, now: datetime | None = None) -> int:
    """Replace this script's prior demo rows with one fresh 24-hour data set."""
    rows = _record_rows(_utc_now(now))
    with database.connection() as connection:
        managed_ids = _managed_row_ids(connection)
        connection.executemany(
            "DELETE FROM audit_logs WHERE id = ?",
            ((row_id,) for row_id in managed_ids),
        )
        connection.executemany(INSERT_AUDIT_LOG, rows)
    return len(rows)


def remove_activity(database: Database) -> int:
    """Remove only rows carrying all of this script's synthetic markers."""
    with database.connection() as connection:
        managed_ids = _managed_row_ids(connection)
        connection.executemany(
            "DELETE FROM audit_logs WHERE id = ?",
            ((row_id,) for row_id in managed_ids),
        )
    return len(managed_ids)


def _default_database_path() -> Path:
    configured_path = os.getenv("AGENTSHEILD_DB_PATH")
    if configured_path:
        return Path(configured_path)
    return REPOSITORY_ROOT / "backend" / "agentshield.db"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Seed or remove synthetic AgentShield gateway activity in a development database."
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="SQLite database path (defaults to AGENTSHEILD_DB_PATH or backend/agentshield.db).",
    )
    parser.add_argument(
        "--remove",
        action="store_true",
        help="Remove only records created and marked by this script.",
    )
    arguments = parser.parse_args()
    database_path = arguments.db or _default_database_path()
    database = Database(str(database_path))

    if arguments.remove:
        removed = remove_activity(database)
        print(f"Removed {removed} synthetic demo activity records from {database.db_path}.")
    else:
        seeded = seed_activity(database)
        print(f"Seeded {seeded} synthetic demo activity records into {database.db_path}.")
        print("Remove only these records with the same command and --remove.")


if __name__ == "__main__":
    main()
