import json
from datetime import datetime, timedelta, timezone
from typing import Literal

from backend.database.db import Database


class AuditStore:
    def __init__(self, database: Database):
        self.database = database

    def save(self, evaluation: dict, request: dict) -> int:
        with self.database.connection() as connection:
            cursor = connection.execute(
                """
                INSERT INTO audit_logs (
                    request_id, agent_id, session_id, tool_name, action,
                    decision, risk_score, risk_level, triggered_policies,
                    reason, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evaluation["request_id"],
                    evaluation["agent_id"],
                    request["session_id"],
                    evaluation["tool_name"],
                    request["action"].lower(),
                    evaluation["decision"],
                    evaluation["risk_score"],
                    evaluation["risk_level"],
                    json.dumps(evaluation["triggered_policies"]),
                    evaluation["reason"],
                    evaluation["timestamp"],
                ),
            )
            return cursor.lastrowid

    def list_logs(self, agent_id: str | None = None, decision: str | None = None, limit: int = 100):
        clauses = []
        parameters = []
        if agent_id:
            clauses.append("agent_id = ?")
            parameters.append(agent_id)
        if decision:
            clauses.append("decision = ?")
            parameters.append(decision)

        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        parameters.append(limit)
        with self.database.connection() as connection:
            rows = connection.execute(
                f"SELECT * FROM audit_logs{where} ORDER BY id DESC LIMIT ?",
                tuple(parameters),
            ).fetchall()

        results = []
        for row in rows:
            item = dict(row)
            item["triggered_policies"] = json.loads(item["triggered_policies"])
            results.append(item)
        return results

    def get_stats(self):
        with self.database.connection() as connection:
            row = connection.execute(
                """
                SELECT
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END), 0) AS allowed,
                    COALESCE(SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END), 0) AS blocked,
                    COALESCE(SUM(CASE WHEN decision = 'REVIEW' THEN 1 ELSE 0 END), 0) AS review,
                    COALESCE(SUM(CASE WHEN risk_level = 'HIGH' THEN 1 ELSE 0 END), 0) AS high_risk
                FROM audit_logs
                """
            ).fetchone()
        return dict(row)

    def activity(
        self,
        interval: Literal["hour", "day"],
        count: int,
        now: datetime | None = None,
    ) -> list[dict[str, int | str]]:
        if interval not in {"hour", "day"}:
            raise ValueError("interval must be hour or day")
        if count < 1:
            raise ValueError("count must be at least 1")

        current = now or datetime.now(timezone.utc)
        current = (
            current.replace(tzinfo=timezone.utc)
            if current.tzinfo is None
            else current.astimezone(timezone.utc)
        )
        if interval == "hour":
            duration = timedelta(hours=1)
            current_bucket = current.replace(
                minute=0,
                second=0,
                microsecond=0,
            )
            sql_bucket_format = "%Y-%m-%dT%H:00:00Z"
        else:
            duration = timedelta(days=1)
            current_bucket = current.replace(
                hour=0,
                minute=0,
                second=0,
                microsecond=0,
            )
            sql_bucket_format = "%Y-%m-%dT00:00:00Z"

        first_bucket = current_bucket - duration * (count - 1)
        end = current_bucket + duration
        buckets = [
            {
                "start": (first_bucket + duration * offset)
                .isoformat()
                .replace("+00:00", "Z"),
                "allow": 0,
                "block": 0,
                "review": 0,
            }
            for offset in range(count)
        ]
        bucket_by_start = {bucket["start"]: bucket for bucket in buckets}

        with self.database.connection() as connection:
            rows = connection.execute(
                """
                SELECT
                    strftime(?, timestamp) AS bucket_start,
                    SUM(CASE WHEN decision = 'ALLOW' THEN 1 ELSE 0 END) AS allow,
                    SUM(CASE WHEN decision = 'BLOCK' THEN 1 ELSE 0 END) AS block,
                    SUM(CASE WHEN decision = 'REVIEW' THEN 1 ELSE 0 END) AS review
                FROM audit_logs
                WHERE julianday(timestamp) >= julianday(?)
                  AND julianday(timestamp) < julianday(?)
                GROUP BY bucket_start
                """,
                (
                    sql_bucket_format,
                    first_bucket.isoformat(),
                    end.isoformat(),
                ),
            ).fetchall()

        for row in rows:
            bucket = bucket_by_start.get(row["bucket_start"])
            if bucket is not None:
                bucket["allow"] = int(row["allow"])
                bucket["block"] = int(row["block"])
                bucket["review"] = int(row["review"])
        return buckets
