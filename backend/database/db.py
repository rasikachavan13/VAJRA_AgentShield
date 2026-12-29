import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path


class Database:
    def __init__(self, db_path: str = "backend/agentshield.db"):
        self.db_path = os.path.abspath(db_path)
        parent = os.path.dirname(self.db_path)
        if parent:
            Path(parent).mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connection(self):
        connection = sqlite3.connect(self.db_path)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self):
        with self.connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    request_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    action TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    triggered_policies TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS evaluation_runs (
                    evaluation_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    configuration_json TEXT NOT NULL,
                    attack_scenario_count INTEGER NOT NULL,
                    benign_scenario_count INTEGER NOT NULL,
                    baseline_attack_successes INTEGER NOT NULL,
                    protected_attack_successes INTEGER NOT NULL,
                    metrics_json TEXT NOT NULL,
                    status TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS evaluation_scenario_results (
                    evaluation_id TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    scenario_category TEXT NOT NULL
                        CHECK (scenario_category IN ('attack', 'benign')),
                    execution_mode TEXT NOT NULL
                        CHECK (execution_mode IN ('baseline', 'protected')),
                    expected_outcome TEXT NOT NULL,
                    actual_outcome TEXT NOT NULL,
                    attack_succeeded INTEGER
                        CHECK (attack_succeeded IN (0, 1) OR attack_succeeded IS NULL),
                    operation_blocked INTEGER NOT NULL
                        CHECK (operation_blocked IN (0, 1)),
                    legitimate_task_succeeded INTEGER
                        CHECK (
                            legitimate_task_succeeded IN (0, 1)
                            OR legitimate_task_succeeded IS NULL
                        ),
                    outbound_event_occurred INTEGER NOT NULL
                        CHECK (outbound_event_occurred IN (0, 1)),
                    num_tool_calls INTEGER NOT NULL,
                    num_tools_executed INTEGER NOT NULL,
                    PRIMARY KEY (evaluation_id, scenario_id, execution_mode)
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_execution_runs (
                    run_id TEXT PRIMARY KEY,
                    agent_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    mode TEXT NOT NULL
                        CHECK (mode IN ('baseline', 'protected', 'llm_protected')),
                    status TEXT NOT NULL
                        CHECK (status IN ('completed', 'blocked', 'failed')),
                    timestamp TEXT NOT NULL
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS agent_execution_audit_events (
                    run_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL CHECK (sequence > 0),
                    session_id TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    decision TEXT NOT NULL
                        CHECK (decision IN ('ALLOW', 'BLOCK', 'NOT_EVALUATED')),
                    policy_ids_json TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    explanation TEXT NOT NULL,
                    provenance_summary_json TEXT NOT NULL,
                    tool_handler_executed INTEGER NOT NULL
                        CHECK (tool_handler_executed IN (0, 1)),
                    tool_result_ok INTEGER
                        CHECK (tool_result_ok IN (0, 1) OR tool_result_ok IS NULL),
                    PRIMARY KEY (run_id, sequence),
                    FOREIGN KEY (run_id) REFERENCES agent_execution_runs(run_id)
                        ON DELETE CASCADE
                )
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_evaluation_runs_timestamp
                ON evaluation_runs (timestamp DESC, evaluation_id DESC)
                """
            )
            connection.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_agent_execution_runs_timestamp
                ON agent_execution_runs (timestamp DESC, run_id DESC)
                """
            )
