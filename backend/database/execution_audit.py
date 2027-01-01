"""SQLite persistence for compact agent execution audit records."""

import json
import sqlite3
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from typing import Literal

from backend.database.db import Database
from backend.mock_tools import TOOL_ARGUMENTS

ExecutionDecision = Literal["ALLOW", "BLOCK", "NOT_EVALUATED"]
KNOWN_POLICY_IDS = frozenset({"POLICY-001", "POLICY-002", "POLICY-003"})


class AgentExecutionAuditStore:
    """Stores run metadata and policy decisions, never raw tool data."""

    def __init__(self, database: Database):
        self.database = database

    def save_run(
        self,
        *,
        run_id: str,
        agent_id: str,
        session_id: str,
        mode: str,
        status: str,
        tool_calls: Sequence[Mapping[str, object]],
    ) -> None:
        timestamp = datetime.now(timezone.utc).isoformat()
        events = [
            self._event_values(run_id, session_id, timestamp, index, call, mode)
            for index, call in enumerate(tool_calls, start=1)
        ]
        with self.database.connection() as connection:
            connection.execute(
                """
                INSERT INTO agent_execution_runs (
                    run_id, agent_id, session_id, mode, status, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (run_id, agent_id, session_id, mode, status, timestamp),
            )
            connection.executemany(
                """
                INSERT INTO agent_execution_audit_events (
                    run_id, sequence, session_id, timestamp, tool_name,
                    decision, policy_ids_json, reason, explanation,
                    provenance_summary_json, tool_handler_executed,
                    tool_result_ok
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                events,
            )

    def get_run(self, run_id: str) -> dict[str, object] | None:
        with self.database.connection() as connection:
            run = connection.execute(
                """
                SELECT run_id, agent_id, session_id, mode, status, timestamp
                FROM agent_execution_runs
                WHERE run_id = ?
                """,
                (run_id,),
            ).fetchone()
            if run is None:
                return None
            rows = connection.execute(
                """
                SELECT sequence, session_id, timestamp, tool_name, decision,
                       policy_ids_json, reason, explanation,
                       provenance_summary_json, tool_handler_executed,
                       tool_result_ok
                FROM agent_execution_audit_events
                WHERE run_id = ?
                ORDER BY sequence
                """,
                (run_id,),
            ).fetchall()
        return {
            **dict(run),
            "events": [_event_from_row(row) for row in rows],
        }

    def list_events(self, limit: int = 100) -> list[dict[str, object]]:
        with self.database.connection() as connection:
            rows = connection.execute(
                """
                SELECT r.run_id, r.agent_id, r.session_id, r.mode, r.status,
                       r.timestamp AS run_timestamp, e.sequence, e.timestamp,
                       e.tool_name, e.decision, e.policy_ids_json,
                       e.reason, e.explanation, e.provenance_summary_json,
                       e.tool_handler_executed, e.tool_result_ok
                FROM agent_execution_audit_events AS e
                JOIN agent_execution_runs AS r ON r.run_id = e.run_id
                ORDER BY e.timestamp DESC, r.timestamp DESC, r.run_id DESC,
                         e.sequence DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [
            {
                **{
                    key: row[key]
                    for key in (
                        "run_id",
                        "agent_id",
                        "session_id",
                        "mode",
                        "status",
                        "run_timestamp",
                    )
                },
                **_event_from_row(row),
            }
            for row in rows
        ]

    @staticmethod
    def _event_values(
        run_id: str,
        session_id: str,
        timestamp: str,
        sequence: int,
        call: Mapping[str, object],
        mode: str,
    ) -> tuple[object, ...]:
        raw_tool_name = call.get("tool_name")
        tool_name = (
            raw_tool_name
            if isinstance(raw_tool_name, str) and raw_tool_name in TOOL_ARGUMENTS
            else "unregistered_tool"
        )
        trace = call.get("security_trace")
        result = call.get("result")
        if isinstance(trace, Mapping):
            decision_value = trace.get("decision")
            if decision_value == "ALLOW":
                decision: ExecutionDecision = "ALLOW"
            elif decision_value == "BLOCK":
                decision = "BLOCK"
            else:
                decision = "NOT_EVALUATED"
            raw_policy_ids = trace.get("policy_ids", [])
            policy_ids = (
                sorted(
                    {
                        policy_id
                        for policy_id in raw_policy_ids
                        if isinstance(policy_id, str)
                        and policy_id in KNOWN_POLICY_IDS
                    }
                )
                if isinstance(raw_policy_ids, list)
                else []
            )
            reason = _safe_text(trace.get("reason"), "No policy reason was provided.")
            explanation = _safe_text(
                trace.get("explanation"),
                "No causal explanation was provided.",
            )
            handler_executed = trace.get("tool_handler_executed") is True
            provenance_summary = _provenance_summary(trace)
        else:
            decision = "NOT_EVALUATED"
            policy_ids = []
            reason = (
                "Baseline mode does not perform a security-policy evaluation."
                if mode == "baseline"
                else "The execution report did not include a security decision."
            )
            explanation = (
                "The inert mock handler ran without the protected dispatcher."
                if mode == "baseline"
                else "No dispatcher trace was available for this tool call."
            )
            handler_executed = mode == "baseline" or isinstance(result, Mapping)
            provenance_summary = {}
        result_ok = result.get("ok") if isinstance(result, Mapping) else None
        if not isinstance(result_ok, bool):
            result_ok = None
        return (
            run_id,
            sequence,
            session_id,
            timestamp,
            tool_name,
            decision,
            json.dumps(policy_ids, separators=(",", ":")),
            reason,
            explanation,
            json.dumps(provenance_summary, sort_keys=True, separators=(",", ":")),
            int(handler_executed),
            None if result_ok is None else int(result_ok),
        )


def _event_from_row(row: sqlite3.Row) -> dict[str, object]:
    result_ok = row["tool_result_ok"]
    return {
        "sequence": int(row["sequence"]),
        "session_id": row["session_id"],
        "timestamp": row["timestamp"],
        "tool_name": row["tool_name"],
        "decision": row["decision"],
        "policy_ids": json.loads(row["policy_ids_json"]),
        "reason": row["reason"],
        "explanation": row["explanation"],
        "provenance_summary": json.loads(row["provenance_summary_json"]),
        "tool_handler_executed": bool(row["tool_handler_executed"]),
        "tool_result_ok": None if result_ok is None else bool(result_ok),
    }


def _provenance_summary(trace: Mapping[str, object]) -> dict[str, object]:
    summary: dict[str, object] = {}
    for key, allowed in (
        ("trust_classification", {"trusted", "untrusted"}),
        ("sensitivity_classification", {"public", "sensitive"}),
        ("destination_trust_classification", {"trusted", "untrusted"}),
    ):
        value = trace.get(key)
        if isinstance(value, str) and value in allowed:
            summary[key] = value
    for key in (
        "provenance_complete",
        "contains_untrusted_instructions",
        "instruction_influence",
    ):
        value = trace.get(key)
        if isinstance(value, bool):
            summary[key] = value
    return summary


def _safe_text(value: object, fallback: str) -> str:
    if not isinstance(value, str) or not value.strip():
        return fallback
    return value.strip()[:1024]
