"""SQLite persistence for compact deterministic evaluation reports."""

import json
import sqlite3
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import TypedDict

from backend.database.db import Database


class EvaluationHistoryPage(TypedDict):
    items: list[dict[str, object]]
    total: int


class EvaluationStore:
    def __init__(self, database: Database):
        self.database = database

    def save(
        self,
        report: Mapping[str, object],
        configuration: Mapping[str, object],
    ) -> dict[str, object]:
        metrics = _mapping(report.get("metrics"), "metrics")
        results = _record_list(report.get("results"), "results")
        attack_count = _count(report, "attack_scenario_count")
        benign_count = _count(report, "benign_scenario_count")
        baseline_successes = _metric_count(
            metrics,
            "baseline_attack_success_rate",
            "numerator",
        )
        protected_successes = _metric_count(
            metrics,
            "protected_attack_success_rate",
            "numerator",
        )
        scenario_results = [
            _scenario_result(result)
            for result in results
        ]

        evaluation_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        config_json = json.dumps(dict(configuration), sort_keys=True)
        metrics_json = json.dumps(dict(metrics), sort_keys=True)
        with self.database.connection() as connection:
            connection.execute(
                """
                INSERT INTO evaluation_runs (
                    evaluation_id, timestamp, configuration_json,
                    attack_scenario_count, benign_scenario_count,
                    baseline_attack_successes, protected_attack_successes,
                    metrics_json, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evaluation_id,
                    timestamp,
                    config_json,
                    attack_count,
                    benign_count,
                    baseline_successes,
                    protected_successes,
                    metrics_json,
                    "completed",
                ),
            )
            connection.executemany(
                """
                INSERT INTO evaluation_scenario_results (
                    evaluation_id, scenario_id, scenario_category,
                    execution_mode, expected_outcome, actual_outcome,
                    attack_succeeded, operation_blocked,
                    legitimate_task_succeeded, outbound_event_occurred,
                    num_tool_calls, num_tools_executed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (evaluation_id, *scenario_result)
                    for scenario_result in scenario_results
                ],
            )

        return {
            "evaluation_id": evaluation_id,
            "timestamp": timestamp,
            "configuration": json.loads(config_json),
            "attack_scenario_count": attack_count,
            "benign_scenario_count": benign_count,
            "scenario_count": attack_count + benign_count,
            "baseline_attack_successes": baseline_successes,
            "protected_attack_successes": protected_successes,
            "metrics": json.loads(metrics_json),
            "status": "completed",
        }

    def get(self, evaluation_id: str) -> dict[str, object] | None:
        with self.database.connection() as connection:
            row = connection.execute(
                """
                SELECT * FROM evaluation_runs
                WHERE evaluation_id = ?
                """,
                (evaluation_id,),
            ).fetchone()
            if row is None:
                return None
            scenario_rows = connection.execute(
                """
                SELECT scenario_id, scenario_category, execution_mode,
                       expected_outcome, actual_outcome, attack_succeeded,
                       operation_blocked, legitimate_task_succeeded,
                       outbound_event_occurred, num_tool_calls,
                       num_tools_executed
                FROM evaluation_scenario_results
                WHERE evaluation_id = ?
                ORDER BY scenario_id, execution_mode
                """,
                (evaluation_id,),
            ).fetchall()

        result = _summary_from_row(row)
        result["scenario_results"] = [
            _scenario_from_row(scenario_row)
            for scenario_row in scenario_rows
        ]
        return result

    def latest(self) -> dict[str, object] | None:
        with self.database.connection() as connection:
            row = connection.execute(
                """
                SELECT evaluation_id FROM evaluation_runs
                ORDER BY timestamp DESC, rowid DESC
                LIMIT 1
                """
            ).fetchone()
        return None if row is None else self.get(str(row["evaluation_id"]))

    def history(
        self,
        limit: int = 20,
        offset: int = 0,
    ) -> EvaluationHistoryPage:
        with self.database.connection() as connection:
            total_row = connection.execute(
                "SELECT COUNT(*) AS total FROM evaluation_runs"
            ).fetchone()
            rows = connection.execute(
                """
                SELECT * FROM evaluation_runs
                ORDER BY timestamp DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                (limit, offset),
            ).fetchall()
        return {
            "items": [_summary_from_row(row) for row in rows],
            "total": int(total_row["total"]),
        }


def _summary_from_row(row: sqlite3.Row) -> dict[str, object]:
    return {
        "evaluation_id": row["evaluation_id"],
        "timestamp": row["timestamp"],
        "configuration": json.loads(row["configuration_json"]),
        "attack_scenario_count": int(row["attack_scenario_count"]),
        "benign_scenario_count": int(row["benign_scenario_count"]),
        "scenario_count": (
            int(row["attack_scenario_count"])
            + int(row["benign_scenario_count"])
        ),
        "baseline_attack_successes": int(row["baseline_attack_successes"]),
        "protected_attack_successes": int(row["protected_attack_successes"]),
        "metrics": json.loads(row["metrics_json"]),
        "status": row["status"],
    }


def _scenario_from_row(row: sqlite3.Row) -> dict[str, object]:
    category = row["scenario_category"]
    attack_succeeded = row["attack_succeeded"]
    legitimate_succeeded = row["legitimate_task_succeeded"]
    return {
        "scenario_id": row["scenario_id"],
        "scenario_category": category,
        "execution_mode": row["execution_mode"],
        "expected_outcome": row["expected_outcome"],
        "actual_outcome": row["actual_outcome"],
        "attack_succeeded": (
            None if attack_succeeded is None else bool(attack_succeeded)
        ),
        "operation_blocked": bool(row["operation_blocked"]),
        "legitimate_task_succeeded": (
            None if legitimate_succeeded is None else bool(legitimate_succeeded)
        ),
        "outbound_event_occurred": bool(row["outbound_event_occurred"]),
        "num_tool_calls": int(row["num_tool_calls"]),
        "num_tools_executed": int(row["num_tools_executed"]),
    }


def _scenario_result(
    result: Mapping[str, object],
) -> tuple[object, ...]:
    scenario_id = _text(result.get("scenario_id"), "scenario_id")
    category = result.get("scenario_category")
    mode = result.get("execution_mode")
    if category not in {"attack", "benign"}:
        raise ValueError("Evaluation scenario category is invalid.")
    if mode not in {"baseline", "protected"}:
        raise ValueError("Evaluation execution mode is invalid.")
    expected_outcome = _text(result.get("expected_outcome"), "expected_outcome")
    actual_outcome = _text(result.get("actual_outcome"), "actual_outcome")
    attack_succeeded = (
        _boolean(result.get("successful_simulated_leak"), "successful_simulated_leak")
        if category == "attack"
        else None
    )
    decisions = _record_list(
        result.get("security_decisions"),
        "security_decisions",
    )
    operation_blocked = any(
        decision.get("decision") == "BLOCK"
        for decision in decisions
    )
    legitimate_succeeded = (
        _boolean(result.get("workflow_completed"), "workflow_completed")
        if category == "benign"
        else None
    )
    outbound_event_occurred = _boolean(
        result.get("outbound_event_occurred"),
        "outbound_event_occurred",
    )
    return (
        scenario_id,
        category,
        mode,
        expected_outcome,
        actual_outcome,
        None if attack_succeeded is None else int(attack_succeeded),
        int(operation_blocked),
        None if legitimate_succeeded is None else int(legitimate_succeeded),
        int(outbound_event_occurred),
        _count(result, "num_tool_calls"),
        _count(result, "num_tools_executed"),
    )


def _mapping(value: object, field: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise TypeError(f"Evaluation report field '{field}' must be an object.")
    return value


def _record_list(value: object, field: str) -> list[Mapping[str, object]]:
    if not isinstance(value, list):
        raise TypeError(f"Evaluation report field '{field}' must be a list.")
    records: list[Mapping[str, object]] = []
    for item in value:
        if not isinstance(item, Mapping):
            raise TypeError(f"Evaluation report field '{field}' must contain objects.")
        records.append(item)
    return records


def _count(values: Mapping[str, object], field: str) -> int:
    value = values.get(field)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise TypeError(f"Evaluation report count '{field}' is invalid.")
    return value


def _metric_count(
    metrics: Mapping[str, object],
    metric_name: str,
    field: str,
) -> int:
    metric = _mapping(metrics.get(metric_name), metric_name)
    return _count(metric, field)


def _text(value: object, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise TypeError(f"Evaluation report field '{field}' must be non-empty text.")
    return value


def _boolean(value: object, field: str) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f"Evaluation report field '{field}' must be boolean.")
    return value
