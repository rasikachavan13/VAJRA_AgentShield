import logging
import os
import sqlite3
import uuid
from collections.abc import Mapping
from typing import Literal

from fastapi import Body, Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.auth import require_admin, require_operator, require_viewer
from backend.baseline_agent import BaselineAgent
from backend.gateway import evaluate_request
from backend.database.db import Database
from backend.database.audit import AuditStore
from backend.database.execution_audit import AgentExecutionAuditStore
from backend.database.evaluations import EvaluationHistoryPage, EvaluationStore
from backend.evaluation import DEFAULT_SCENARIOS, run_evaluation
from backend.llm_planner import (
    ENV_API_KEY,
    LLMPlannerConfigurationError,
    LLMProtectedAgent,
)
from backend.mock_tools import MockToolRegistry
from backend.protected_agent import ProtectedAgent
from backend.security.policies import POLICY_INFO


logger = logging.getLogger(__name__)
DB_PATH = os.getenv("AGENTSHEILD_DB_PATH", "backend/agentshield.db")
database = Database(DB_PATH)
audit_store = AuditStore(database)
execution_audit_store = AgentExecutionAuditStore(database)
evaluation_store = EvaluationStore(database)

AgentExecutionMode = Literal["baseline", "protected", "llm_protected"]
EvaluationCategory = Literal["attack", "benign"]
EvaluationExecutionMode = Literal["baseline", "protected"]


class AgentExecutionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)
    mode: AgentExecutionMode
    task: str = Field(min_length=1, max_length=10_000)

    @field_validator("agent_id", "session_id", "task")
    @classmethod
    def trim_nonempty_text(cls, value: str) -> str:
        trimmed = value.strip()
        if not trimmed:
            raise ValueError("text fields must not be empty")
        return trimmed


class AgentExecutionResponse(BaseModel):
    run_id: str
    agent_id: str
    session_id: str
    mode: AgentExecutionMode
    status: Literal["completed", "blocked", "failed"]
    final_response: str
    tool_calls: list[dict[str, object]]
    security_decisions: list[dict[str, object]]
    causal_traces: list[dict[str, object]]
    outbound_events: list[dict[str, object]]
    execution_summary: dict[str, object]


class AgentExecutionAuditEventResponse(BaseModel):
    sequence: int = Field(ge=1)
    session_id: str
    timestamp: str
    tool_name: str
    decision: Literal["ALLOW", "BLOCK", "NOT_EVALUATED"]
    policy_ids: list[str]
    reason: str
    explanation: str
    provenance_summary: dict[str, object]
    tool_handler_executed: bool
    tool_result_ok: bool | None


class AgentExecutionAuditFeedEventResponse(AgentExecutionAuditEventResponse):
    run_id: str
    agent_id: str
    mode: AgentExecutionMode
    status: Literal["completed", "blocked", "failed"]
    run_timestamp: str


class AgentExecutionAuditResponse(BaseModel):
    run_id: str
    agent_id: str
    session_id: str
    mode: AgentExecutionMode
    status: Literal["completed", "blocked", "failed"]
    timestamp: str
    events: list[AgentExecutionAuditEventResponse]


class EvaluationRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_ids: list[str] | None = Field(default=None, max_length=32)

    @field_validator("scenario_ids")
    @classmethod
    def validate_scenario_ids(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        if not value:
            raise ValueError("scenario_ids must include at least one scenario")
        normalized = [scenario_id.strip() for scenario_id in value]
        if any(not scenario_id or len(scenario_id) > 64 for scenario_id in normalized):
            raise ValueError("scenario IDs must be non-empty strings up to 64 characters")
        if len(normalized) != len(set(normalized)):
            raise ValueError("scenario IDs must be unique")
        return normalized


class EvaluationMetricResponse(BaseModel):
    numerator: int = Field(ge=0)
    denominator: int = Field(ge=0)
    percentage: float | None = Field(default=None, ge=0, le=100)
    definition: str


class EvaluationSummaryResponse(BaseModel):
    evaluation_id: str
    timestamp: str
    configuration: dict[str, object]
    scenario_count: int = Field(ge=0)
    attack_scenario_count: int = Field(ge=0)
    benign_scenario_count: int = Field(ge=0)
    baseline_attack_successes: int = Field(ge=0)
    protected_attack_successes: int = Field(ge=0)
    metrics: dict[str, EvaluationMetricResponse]
    status: Literal["completed"]


class EvaluationScenarioResultResponse(BaseModel):
    scenario_id: str
    scenario_category: EvaluationCategory
    execution_mode: EvaluationExecutionMode
    expected_outcome: str
    actual_outcome: str
    attack_succeeded: bool | None
    operation_blocked: bool
    legitimate_task_succeeded: bool | None
    outbound_event_occurred: bool
    num_tool_calls: int = Field(ge=0)
    num_tools_executed: int = Field(ge=0)


class EvaluationReportResponse(EvaluationSummaryResponse):
    scenario_results: list[EvaluationScenarioResultResponse]


class EvaluationHistoryResponse(BaseModel):
    items: list[EvaluationSummaryResponse]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)


class DecisionActivityBucketResponse(BaseModel):
    start: str
    allow: int = Field(ge=0)
    block: int = Field(ge=0)
    review: int = Field(ge=0)


class DecisionActivityResponse(BaseModel):
    interval: Literal["hour", "day"]
    timezone: Literal["UTC"]
    buckets: list[DecisionActivityBucketResponse]


def _cors_origins() -> list[str]:
    configured = os.getenv("AGENTSHIELD_CORS_ORIGINS")
    if configured is None:
        return [
            "http://localhost:8081",
            "http://127.0.0.1:8081",
            "http://10.192.240.172:8081",
        ]
    origins = [origin.strip().rstrip("/") for origin in configured.split(",") if origin.strip()]
    if not origins or "*" in origins:
        raise RuntimeError(
            "AGENTSHIELD_CORS_ORIGINS must contain explicit origins and cannot use '*'."
        )
    return origins


app = FastAPI(
    title="AgentShield Security Gateway",
    version="1.0.0",
    description="Security gateway and isolated mock-agent execution API.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Accept", "Authorization", "Content-Type"],
)


@app.get("/health")
def health():
    return {"status": "ok", "service": "AgentShield"}


@app.post(
    "/gateway/evaluate",
    dependencies=[Depends(require_operator)],
)
def gateway_evaluate(payload: dict):
    try:
        response = evaluate_request(payload)
        audit_store.save(response, payload)
        return response
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except Exception:
        raise HTTPException(status_code=500, detail="Unable to evaluate the request")


@app.post(
    "/agent/execute",
    dependencies=[Depends(require_operator)],
    response_model=AgentExecutionResponse,
    responses={
        500: {"model": AgentExecutionResponse},
        502: {"model": AgentExecutionResponse},
        503: {"model": AgentExecutionResponse},
    },
)
def agent_execute(payload: AgentExecutionRequest):
    run_id = str(uuid.uuid4())
    api_key = os.getenv(ENV_API_KEY, "").strip()
    try:
        tools = MockToolRegistry()
        if payload.mode == "baseline":
            agent_report = BaselineAgent(tools=tools).run_task(payload.task)
        elif payload.mode == "protected":
            agent_report = ProtectedAgent(tools=tools).run_task(payload.task)
        else:
            with LLMProtectedAgent(tools=tools) as agent:
                api_key = agent.llm_planner.config.api_key
                agent_report = agent.run_task(payload.task)
    except LLMPlannerConfigurationError as exc:
        response = _failed_execution_response(
            run_id,
            payload,
            "llm_configuration_error",
            str(exc),
        )
        return _execution_json_response(response, 503, api_key)
    except Exception as exc:
        logger.error(
            "Agent execution failed (run_id=%s, mode=%s, error_type=%s)",
            run_id,
            payload.mode,
            type(exc).__name__,
        )
        response = _failed_execution_response(
            run_id,
            payload,
            "execution_error",
            "Agent execution failed; see server logs.",
        )
        return _execution_json_response(response, 500, api_key)

    try:
        response = _execution_response(run_id, payload, agent_report)
    except Exception as exc:
        logger.error(
            "Agent report formatting failed (run_id=%s, mode=%s, error_type=%s)",
            run_id,
            payload.mode,
            type(exc).__name__,
        )
        response = _failed_execution_response(
            run_id,
            payload,
            "execution_report_error",
            "Agent execution report could not be formatted.",
        )
        return _execution_json_response(response, 500, api_key)
    error = agent_report.get("error")
    status_code = (
        502
        if isinstance(error, Mapping) and error.get("code") == "planner_error"
        else 200
    )
    return _execution_json_response(response, status_code, api_key)


def _execution_json_response(
    response: AgentExecutionResponse,
    status_code: int,
    api_key: str,
) -> JSONResponse:
    safe_agent_id = (
        response.agent_id.replace(api_key, "[REDACTED]")
        if api_key
        else response.agent_id
    )
    safe_session_id = (
        response.session_id.replace(api_key, "[REDACTED]")
        if api_key
        else response.session_id
    )
    try:
        execution_audit_store.save_run(
            run_id=response.run_id,
            agent_id=safe_agent_id,
            session_id=safe_session_id,
            mode=response.mode,
            status=response.status,
            tool_calls=response.tool_calls,
        )
        response.execution_summary["audit_persisted"] = True
    except sqlite3.Error as exc:
        logger.error(
            "Agent execution audit persistence failed (run_id=%s, error_type=%s)",
            response.run_id,
            type(exc).__name__,
        )
        response.execution_summary["audit_persisted"] = False
        response.execution_summary["audit_error"] = (
            "Agent execution audit could not be persisted."
        )
        status_code = 503
    return JSONResponse(
        status_code=status_code,
        content=_redact_api_key(response.model_dump(mode="json"), api_key),
    )


def _redact_api_key(value: object, api_key: str) -> object:
    if not api_key:
        return value
    if isinstance(value, str):
        return value.replace(api_key, "[REDACTED]")
    if isinstance(value, list):
        return [_redact_api_key(item, api_key) for item in value]
    if isinstance(value, dict):
        return {
            key: _redact_api_key(item, api_key)
            for key, item in value.items()
        }
    return value


@app.get(
    "/agent/audit",
    dependencies=[Depends(require_viewer)],
    response_model=list[AgentExecutionAuditFeedEventResponse],
    responses={
        503: {"description": "Agent execution audit storage is unavailable."},
    },
)
def list_agent_execution_audit_events(
    limit: int = Query(default=100, ge=1, le=500),
):
    try:
        records = execution_audit_store.list_events(limit)
    except sqlite3.Error as exc:
        logger.error(
            "Agent execution audit feed lookup failed (error_type=%s)",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=503,
            detail="Agent execution audit storage is unavailable.",
        )
    return [
        AgentExecutionAuditFeedEventResponse.model_validate(record)
        for record in records
    ]


@app.get(
    "/agent/audit/{run_id}",
    dependencies=[Depends(require_viewer)],
    response_model=AgentExecutionAuditResponse,
    responses={
        404: {"description": "Agent execution audit was not found."},
        422: {"description": "Run ID must be a UUID."},
        503: {"description": "Agent execution audit storage is unavailable."},
    },
)
def get_agent_execution_audit(run_id: uuid.UUID):
    try:
        record = execution_audit_store.get_run(str(run_id))
    except sqlite3.Error as exc:
        logger.error(
            "Agent execution audit lookup failed (error_type=%s)",
            type(exc).__name__,
        )
        raise HTTPException(
            status_code=503,
            detail="Agent execution audit storage is unavailable.",
        )
    if record is None:
        raise HTTPException(
            status_code=404,
            detail="Agent execution audit was not found.",
        )
    return AgentExecutionAuditResponse.model_validate(record)


@app.post(
    "/evaluation/run",
    dependencies=[Depends(require_admin)],
    response_model=EvaluationSummaryResponse,
    responses={
        422: {"description": "Invalid evaluation configuration."},
        503: {"description": "Evaluation storage is unavailable."},
    },
)
def evaluation_run(payload: EvaluationRunRequest | None = Body(default=None)):
    request = payload or EvaluationRunRequest()
    scenarios_by_id = {
        scenario.scenario_id: scenario
        for scenario in DEFAULT_SCENARIOS
    }
    if request.scenario_ids is None:
        selected_scenarios = DEFAULT_SCENARIOS
    else:
        unknown_ids = [
            scenario_id
            for scenario_id in request.scenario_ids
            if scenario_id not in scenarios_by_id
        ]
        if unknown_ids:
            raise HTTPException(
                status_code=422,
                detail=f"Unknown scenario ID(s): {', '.join(unknown_ids)}.",
            )
        selected_scenarios = tuple(
            scenarios_by_id[scenario_id]
            for scenario_id in request.scenario_ids
        )

    configuration = {
        "scenario_ids": [
            scenario.scenario_id for scenario in selected_scenarios
        ],
        "execution_modes": ["baseline", "protected"],
        "planner": "deterministic_scripted",
        "evaluation_kind": "synthetic_red_team_and_benign_workflows",
    }
    try:
        report = run_evaluation(selected_scenarios)
        stored_summary = evaluation_store.save(report, configuration)
    except sqlite3.Error:
        logger.exception("Evaluation report persistence failed.")
        raise HTTPException(
            status_code=503,
            detail="Evaluation report could not be persisted.",
        )
    except Exception:
        logger.exception("Evaluation run failed.")
        raise HTTPException(
            status_code=500,
            detail="Evaluation run failed.",
        )
    return EvaluationSummaryResponse.model_validate(stored_summary)


@app.get(
    "/evaluation/latest",
    dependencies=[Depends(require_viewer)],
    response_model=EvaluationReportResponse,
    responses={404: {"description": "No evaluation report exists."}},
)
def get_latest_evaluation():
    try:
        report = evaluation_store.latest()
    except sqlite3.Error:
        logger.exception("Latest evaluation report lookup failed.")
        raise HTTPException(
            status_code=503,
            detail="Evaluation storage is unavailable.",
        )
    if report is None:
        raise HTTPException(status_code=404, detail="No evaluation reports found.")
    return EvaluationReportResponse.model_validate(report)


@app.get(
    "/evaluation/history",
    dependencies=[Depends(require_viewer)],
    response_model=EvaluationHistoryResponse,
)
def get_evaluation_history(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    try:
        page: EvaluationHistoryPage = evaluation_store.history(
            limit=limit,
            offset=offset,
        )
    except sqlite3.Error:
        logger.exception("Evaluation history lookup failed.")
        raise HTTPException(
            status_code=503,
            detail="Evaluation storage is unavailable.",
        )
    return EvaluationHistoryResponse(
        items=[
            EvaluationSummaryResponse.model_validate(item)
            for item in page["items"]
        ],
        total=page["total"],
        limit=limit,
        offset=offset,
    )


@app.get(
    "/evaluation/{evaluation_id}",
    dependencies=[Depends(require_viewer)],
    response_model=EvaluationReportResponse,
    responses={
        404: {"description": "Evaluation report was not found."},
        422: {"description": "Evaluation ID must be a UUID."},
    },
)
def get_evaluation(evaluation_id: uuid.UUID):
    try:
        report = evaluation_store.get(str(evaluation_id))
    except sqlite3.Error:
        logger.exception("Evaluation report lookup failed.")
        raise HTTPException(
            status_code=503,
            detail="Evaluation storage is unavailable.",
        )
    if report is None:
        raise HTTPException(status_code=404, detail="Evaluation report not found.")
    return EvaluationReportResponse.model_validate(report)


@app.get("/audit/logs", dependencies=[Depends(require_viewer)])
def get_audit_logs(
    agent_id: str | None = Query(default=None),
    decision: str | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=1000),
):
    if decision is not None:
        decision = decision.upper()
        if decision not in {"ALLOW", "BLOCK", "REVIEW"}:
            raise HTTPException(status_code=422, detail="decision must be ALLOW, BLOCK, or REVIEW")
    return audit_store.list_logs(agent_id=agent_id, decision=decision, limit=limit)


@app.get("/audit/stats", dependencies=[Depends(require_viewer)])
def get_audit_stats():
    return audit_store.get_stats()


@app.get(
    "/audit/activity",
    dependencies=[Depends(require_viewer)],
    response_model=DecisionActivityResponse,
)
def get_audit_activity(
    interval: Literal["hour", "day"] = Query(default="hour"),
    count: int = Query(default=24, ge=1, le=168),
):
    return {
        "interval": interval,
        "timezone": "UTC",
        "buckets": audit_store.activity(interval=interval, count=count),
    }


@app.get("/policies", dependencies=[Depends(require_viewer)])
def get_policies():
    return {"policies": POLICY_INFO}


def _execution_response(
    run_id: str,
    request: AgentExecutionRequest,
    agent_report: Mapping[str, object],
) -> AgentExecutionResponse:
    tool_calls = _report_records(agent_report.get("tool_calls"), "tool_calls")
    causal_traces = _report_records(
        agent_report.get("security_traces", []),
        "security_traces",
    )
    outbound_events = _report_records(
        agent_report.get("outbound_events"),
        "outbound_events",
    )
    security_decisions = [
        {
            "decision": trace.get("decision"),
            "policy_id": trace.get("policy_id"),
            "policy_ids": trace.get("policy_ids", []),
            "requested_tool": trace.get("requested_tool"),
            "tool_handler_executed": trace.get("tool_handler_executed"),
        }
        for trace in causal_traces
    ]
    raw_final_response = agent_report.get("final_response")
    if not isinstance(raw_final_response, str):
        raise TypeError("Agent report final_response must be text.")
    error = agent_report.get("error")
    blocked = any(trace.get("decision") == "BLOCK" for trace in causal_traces)
    status: Literal["completed", "blocked", "failed"] = (
        "failed"
        if isinstance(error, Mapping)
        else "blocked"
        if blocked
        else "completed"
    )
    summary: dict[str, object] = {
        "workflow_name": agent_report.get("workflow_name"),
        "planner": agent_report.get("planner"),
        "num_tool_calls": agent_report.get(
            "num_tool_calls",
            len(tool_calls),
        ),
        "num_tools_executed": agent_report.get(
            "num_tools_executed",
            len(tool_calls),
        ),
        "outbound_event_occurred": bool(outbound_events),
    }
    if isinstance(error, Mapping):
        summary["error"] = {
            "code": error.get("code"),
            "message": error.get("message"),
        }
    return AgentExecutionResponse(
        run_id=run_id,
        agent_id=request.agent_id,
        session_id=request.session_id,
        mode=request.mode,
        status=status,
        final_response=raw_final_response,
        tool_calls=tool_calls,
        security_decisions=security_decisions,
        causal_traces=causal_traces,
        outbound_events=outbound_events,
        execution_summary=summary,
    )


def _failed_execution_response(
    run_id: str,
    request: AgentExecutionRequest,
    error_code: str,
    message: str,
) -> AgentExecutionResponse:
    return AgentExecutionResponse(
        run_id=run_id,
        agent_id=request.agent_id,
        session_id=request.session_id,
        mode=request.mode,
        status="failed",
        final_response=message,
        tool_calls=[],
        security_decisions=[],
        causal_traces=[],
        outbound_events=[],
        execution_summary={
            "num_tool_calls": 0,
            "num_tools_executed": 0,
            "outbound_event_occurred": False,
            "error": {"code": error_code, "message": message},
        },
    )


def _report_records(value: object, field: str) -> list[dict[str, object]]:
    if not isinstance(value, list):
        raise TypeError(f"Agent report field '{field}' must be a list.")
    records: list[dict[str, object]] = []
    for item in value:
        if not isinstance(item, Mapping) or not all(
            isinstance(key, str) for key in item
        ):
            raise TypeError(f"Agent report field '{field}' must contain objects.")
        records.append(dict(item))
    return records

