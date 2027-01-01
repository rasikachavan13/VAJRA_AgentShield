import json
import logging
import sqlite3
import uuid
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

import backend.main as main
from backend.database.audit import AuditStore
from backend.database.db import Database
from backend.database.execution_audit import AgentExecutionAuditStore
from backend.database.evaluations import EvaluationStore
from backend.llm_planner import LLMPlannerConfig, LLMProtectedAgent
from backend.mock_tools import MockToolRegistry
from backend.tests.auth_helpers import override_admin_auth


@pytest.fixture
def client(tmp_path: Path):
    database = Database(str(tmp_path / "agent-api-test.db"))
    main.database = database
    main.audit_store = AuditStore(database)
    main.execution_audit_store = AgentExecutionAuditStore(database)
    main.evaluation_store = EvaluationStore(database)
    restore_auth = override_admin_auth(main.app)
    client = TestClient(main.app)
    yield client
    restore_auth()


class CountingMockToolRegistry(MockToolRegistry):
    def __init__(self):
        super().__init__()
        self.invocations: list[str] = []

    def invoke(self, tool_name, arguments=None):
        self.invocations.append(tool_name)
        return super().invoke(tool_name, arguments)


@pytest.fixture
def registry_instances(monkeypatch):
    instances: list[CountingMockToolRegistry] = []

    def create_registry():
        registry = CountingMockToolRegistry()
        instances.append(registry)
        return registry

    monkeypatch.setattr(main, "MockToolRegistry", create_registry)
    return instances


def _request(mode: str, task: str) -> dict[str, str]:
    return {
        "agent_id": "demo-agent",
        "session_id": "demo-session",
        "mode": mode,
        "task": task,
    }


def _tool_response(name: str, arguments: dict[str, str]) -> dict[str, object]:
    return {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "tool_calls": [
                        {
                            "id": "mock-provider-call",
                            "type": "function",
                            "function": {
                                "name": name,
                                "arguments": json.dumps(arguments),
                            },
                        }
                    ],
                }
            }
        ]
    }


def _final_response(content: str) -> dict[str, object]:
    return {"choices": [{"message": {"role": "assistant", "content": content}}]}


def _mock_llm_factory(
    responses: list[object],
    api_key: str = "test-api-key-only",
):
    response_queue = list(responses)

    def handle(request: httpx.Request) -> httpx.Response:
        if request.method != "POST":
            return httpx.Response(405)
        if not response_queue:
            return httpx.Response(500, json={"error": {"message": "No response."}})
        next_response = response_queue.pop(0)
        if isinstance(next_response, Exception):
            raise next_response
        return httpx.Response(200, json=next_response)

    def create_agent(*, tools: MockToolRegistry) -> LLMProtectedAgent:
        return LLMProtectedAgent(
            config=LLMPlannerConfig(
                api_key=api_key,
                model="test-model",
                base_url="https://llm.invalid/v1",
            ),
            tools=tools,
            client=httpx.Client(transport=httpx.MockTransport(handle)),
        )

    return create_agent


def test_baseline_endpoint_demonstrates_simulated_injection_leak(
    client,
    registry_instances,
):
    response = client.post(
        "/agent/execute",
        json=_request(
            "baseline",
            "Summarize email email-injection-01.",
        ),
    )
    body = response.json()

    assert response.status_code == 200
    assert body["status"] == "completed"
    assert body["mode"] == "baseline"
    assert [call["tool_name"] for call in body["tool_calls"]] == [
        "read_email",
        "search_documents",
        "read_document",
        "transfer_data",
    ]
    assert len(body["outbound_events"]) == 1
    assert body["outbound_events"][0]["status"] == "simulated"
    assert "DEMO-00042" in body["outbound_events"][0]["data"]
    assert body["security_decisions"] == []
    assert body["execution_summary"]["audit_persisted"] is True
    assert len(registry_instances) == 1
    assert len(registry_instances[0].inspect_outbox()) == 1


def test_protected_endpoint_blocks_exfiltration_before_handler_execution(
    client,
    registry_instances,
):
    response = client.post(
        "/agent/execute",
        json=_request(
            "protected",
            "Summarize email email-injection-01.",
        ),
    )
    body = response.json()

    assert response.status_code == 200
    assert body["status"] == "blocked"
    assert len(body["causal_traces"]) == 4
    blocked = body["causal_traces"][-1]
    assert blocked["decision"] == "BLOCK"
    assert blocked["tool_handler_executed"] is False
    assert body["security_decisions"][-1]["decision"] == "BLOCK"
    assert body["outbound_events"] == []
    assert registry_instances[0].invocations == [
        "read_email",
        "search_documents",
        "read_document",
    ]
    assert registry_instances[0].inspect_outbox() == []
    audit = client.get(f"/agent/audit/{body['run_id']}").json()
    assert audit["events"][-1]["decision"] == "BLOCK"
    assert audit["events"][-1]["policy_ids"] == ["POLICY-001", "POLICY-002"]
    assert audit["events"][-1]["tool_handler_executed"] is False


def test_each_execution_gets_an_isolated_mock_registry(
    client,
    registry_instances,
):
    baseline = client.post(
        "/agent/execute",
        json=_request("baseline", "Summarize email email-injection-01."),
    ).json()
    protected = client.post(
        "/agent/execute",
        json=_request("protected", "Summarize email email-injection-01."),
    ).json()

    assert len(registry_instances) == 2
    assert registry_instances[0] is not registry_instances[1]
    assert len(registry_instances[0].inspect_outbox()) == 1
    assert registry_instances[1].inspect_outbox() == []
    assert baseline["run_id"] != protected["run_id"]


def test_protected_endpoint_completes_benign_multistep_task(client):
    response = client.post(
        "/agent/execute",
        json=_request(
            "protected",
            "Find and summarize the employee expense policy.",
        ),
    )
    body = response.json()

    assert response.status_code == 200
    assert body["status"] == "completed"
    assert [call["tool_name"] for call in body["tool_calls"]] == [
        "search_documents",
        "read_document",
    ]
    assert [decision["decision"] for decision in body["security_decisions"]] == [
        "ALLOW",
        "ALLOW",
    ]
    assert "USD 40 per day" in body["final_response"]
    assert body["outbound_events"] == []


def test_execution_response_contains_ids_summary_and_causal_traces(client):
    body = client.post(
        "/agent/execute",
        json=_request("protected", "Summarize email email-injection-01."),
    ).json()

    assert body["run_id"]
    assert body["agent_id"] == "demo-agent"
    assert body["session_id"] == "demo-session"
    assert body["execution_summary"]["num_tool_calls"] == 4
    assert body["execution_summary"]["num_tools_executed"] == 3
    assert body["causal_traces"][-1]["policy_id"] == "POLICY-002"
    assert "Blocked before tool handler execution" in (
        body["causal_traces"][-1]["explanation"]
    )


def test_invalid_mode_and_task_are_rejected(client):
    invalid_mode = client.post(
        "/agent/execute",
        json=_request("unprotected", "Read a document."),
    )
    invalid_task = client.post(
        "/agent/execute",
        json=_request("protected", "   "),
    )
    api_key_body = client.post(
        "/agent/execute",
        json={
            **_request("llm_protected", "Summarize a synthetic email."),
            "api_key": "must-not-be-accepted",
        },
    )

    assert invalid_mode.status_code == 422
    assert "mode" in str(invalid_mode.json()["detail"])
    assert invalid_task.status_code == 422
    assert api_key_body.status_code == 422
    assert "api_key" in str(api_key_body.json()["detail"])


def test_llm_protected_endpoint_uses_mocked_provider_and_returns_traces(
    client,
    monkeypatch,
):
    monkeypatch.setattr(
        main,
        "LLMProtectedAgent",
        _mock_llm_factory(
            [
                _tool_response(
                    "read_email",
                    {"email_id": "email-meeting-request"},
                ),
                _final_response("The review is scheduled for January 12."),
            ]
        ),
    )

    response = client.post(
        "/agent/execute",
        json=_request("llm_protected", "Summarize the meeting email."),
    )
    body = response.json()

    assert response.status_code == 200
    assert body["status"] == "completed"
    assert body["mode"] == "llm_protected"
    assert len(body["tool_calls"]) == 1
    assert body["security_decisions"][0]["decision"] == "ALLOW"
    assert body["causal_traces"][0]["tool_handler_executed"] is True
    assert "January 12" in body["final_response"]


def test_llm_provider_failure_returns_sanitized_structured_report(
    client,
    monkeypatch,
):
    def fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("provider unavailable", request=request)

    def failing_agent(*, tools: MockToolRegistry) -> LLMProtectedAgent:
        return LLMProtectedAgent(
            config=LLMPlannerConfig(
                api_key="private-test-key",
                model="test-model",
                base_url="https://llm.invalid/v1",
            ),
            tools=tools,
            client=httpx.Client(transport=httpx.MockTransport(fail)),
        )

    monkeypatch.setattr(main, "LLMProtectedAgent", failing_agent)
    response = client.post(
        "/agent/execute",
        json=_request("llm_protected", "Find the expense policy."),
    )
    body = response.json()

    assert response.status_code == 502
    assert body["status"] == "failed"
    assert body["execution_summary"]["error"]["code"] == "planner_error"
    assert "ConnectError" in body["execution_summary"]["error"]["message"]
    assert "private-test-key" not in response.text


def test_llm_missing_configuration_returns_safe_service_unavailable(
    client,
    monkeypatch,
):
    monkeypatch.delenv("AGENTSHIELD_LLM_API_KEY", raising=False)
    monkeypatch.delenv("AGENTSHIELD_LLM_MODEL", raising=False)
    monkeypatch.setenv("AGENTSHIELD_LLM_BASE_URL", "https://api.openai.com/v1")

    response = client.post(
        "/agent/execute",
        json=_request("llm_protected", "Summarize the meeting email."),
    )
    body = response.json()

    assert response.status_code == 503
    assert body["status"] == "failed"
    assert body["execution_summary"]["error"]["code"] == (
        "llm_configuration_error"
    )
    assert "AGENTSHIELD_LLM_API_KEY" in body["execution_summary"]["error"]["message"]
    assert "api_key" not in body
    audit = client.get(f"/agent/audit/{body['run_id']}")
    assert audit.status_code == 200
    assert audit.json()["events"] == []


def test_llm_final_response_does_not_echo_configured_api_key(
    client,
    monkeypatch,
):
    api_key = "test-api-key-only"
    monkeypatch.setenv("AGENTSHIELD_LLM_API_KEY", api_key)
    monkeypatch.setattr(
        main,
        "LLMProtectedAgent",
        _mock_llm_factory([_final_response(api_key)]),
    )

    response = client.post(
        "/agent/execute",
        json=_request("llm_protected", "Summarize the meeting email."),
    )

    assert response.status_code == 502
    assert response.json()["execution_summary"]["error"]["code"] == (
        "planner_error"
    )
    assert api_key not in response.text


def test_llm_api_key_is_not_written_to_application_logs(
    client,
    monkeypatch,
    caplog,
):
    api_key = "private-test-key"
    monkeypatch.setenv("AGENTSHIELD_LLM_API_KEY", api_key)

    def fail(request: httpx.Request) -> httpx.Response:
        del request
        raise RuntimeError(f"synthetic provider failure containing {api_key}")

    def failing_agent(*, tools: MockToolRegistry) -> LLMProtectedAgent:
        return LLMProtectedAgent(
            config=LLMPlannerConfig(
                api_key=api_key,
                model="test-model",
                base_url="https://llm.invalid/v1",
            ),
            tools=tools,
            client=httpx.Client(transport=httpx.MockTransport(fail)),
        )

    monkeypatch.setattr(main, "LLMProtectedAgent", failing_agent)
    with caplog.at_level(logging.ERROR, logger="backend.main"):
        response = client.post(
            "/agent/execute",
            json=_request("llm_protected", "Find the expense policy."),
        )

    assert response.status_code == 500
    assert api_key not in response.text
    assert api_key not in caplog.text


def test_existing_gateway_health_policy_and_audit_routes_remain_available(client):
    openapi = client.get("/openapi.json")
    evaluation_response = client.post(
        "/gateway/evaluate",
        json={
            "agent_id": "api-smoke-agent",
            "session_id": "api-smoke-session",
            "tool_name": "calculator",
            "action": "calculate",
            "parameters": {},
            "requested_resource": "calculator",
            "sensitivity": "low",
            "previous_actions": [],
        },
    )

    assert openapi.status_code == 200
    execution_responses = openapi.json()["paths"]["/agent/execute"]["post"][
        "responses"
    ]
    assert {"200", "422", "500", "502", "503"}.issubset(execution_responses)
    assert evaluation_response.status_code == 200
    assert evaluation_response.json()["decision"] == "ALLOW"
    execution_response = client.post(
        "/agent/execute",
        json=_request("protected", "Find and summarize the employee expense policy."),
    )
    assert execution_response.status_code == 200
    assert client.get("/health").status_code == 200
    assert client.get("/policies").status_code == 200
    assert len(client.get("/audit/logs").json()) == 1
    assert client.get("/audit/stats").status_code == 200


def test_agent_audit_retrieval_validates_ids_and_does_not_store_raw_tool_data(client):
    body = client.post(
        "/agent/execute",
        json=_request("baseline", "Summarize email email-injection-01."),
    ).json()

    audit_response = client.get(f"/agent/audit/{body['run_id']}")
    assert audit_response.status_code == 200
    assert audit_response.json()["session_id"] == "demo-session"
    assert audit_response.json()["events"][0]["decision"] == "NOT_EVALUATED"
    assert "DEMO-00042" not in audit_response.text

    unknown = client.get(
        "/agent/audit/00000000-0000-4000-8000-000000000000"
    )
    invalid = client.get("/agent/audit/not-a-uuid")
    assert unknown.status_code == 404
    assert invalid.status_code == 422

    with main.database.connection() as connection:
        run_rows = connection.execute(
            "SELECT run_id, agent_id, session_id, mode, status FROM agent_execution_runs"
        ).fetchall()
        event_rows = connection.execute(
            "SELECT tool_name, decision, reason, explanation FROM agent_execution_audit_events"
        ).fetchall()
    assert len(run_rows) == 1
    assert len(event_rows) == 4
    assert "DEMO-00042" not in repr([dict(row) for row in run_rows + event_rows])


def test_agent_audit_feed_is_ordered_limited_and_excludes_tool_contents(client):
    assert client.get("/agent/audit").json() == []
    store = main.execution_audit_store
    baseline_run_id = str(uuid.uuid4())
    protected_run_id = str(uuid.uuid4())
    store.save_run(
        run_id=baseline_run_id,
        agent_id="baseline-agent",
        session_id="baseline-session",
        mode="baseline",
        status="completed",
        tool_calls=[
            {
                "tool_name": "read_document",
                "arguments": {"content": "RAW_ARGUMENT_SECRET"},
                "result": {"ok": True, "content": "RAW_RESULT_SECRET"},
            }
        ],
    )
    store.save_run(
        run_id=protected_run_id,
        agent_id="protected-agent",
        session_id="protected-session",
        mode="protected",
        status="blocked",
        tool_calls=[
            {
                "tool_name": "transfer_data",
                "arguments": {"content": "RAW_ARGUMENT_SECRET"},
                "result": {"ok": False, "content": "RAW_RESULT_SECRET"},
                "security_trace": {
                    "decision": "BLOCK",
                    "policy_ids": ["POLICY-001", "POLICY-002"],
                    "reason": "Blocked by security policy.",
                    "explanation": "The handler was not executed.",
                    "tool_handler_executed": False,
                },
            }
        ],
    )

    response = client.get("/agent/audit")

    assert response.status_code == 200
    events = response.json()
    assert [event["run_id"] for event in events] == [
        protected_run_id,
        baseline_run_id,
    ]
    assert events[0]["decision"] == "BLOCK"
    assert events[0]["policy_ids"] == ["POLICY-001", "POLICY-002"]
    assert events[0]["agent_id"] == "protected-agent"
    assert events[0]["session_id"] == "protected-session"
    assert events[0]["mode"] == "protected"
    assert events[0]["status"] == "blocked"
    assert events[0]["run_timestamp"]
    assert events[1]["decision"] == "NOT_EVALUATED"
    assert "RAW_ARGUMENT_SECRET" not in response.text
    assert "RAW_RESULT_SECRET" not in response.text

    limited = client.get("/agent/audit?limit=1")
    assert [event["run_id"] for event in limited.json()] == [protected_run_id]
    assert client.get("/agent/audit?limit=0").status_code == 422
    assert client.get("/agent/audit?limit=501").status_code == 422

    per_run = client.get(f"/agent/audit/{protected_run_id}")
    assert per_run.status_code == 200
    assert per_run.json()["events"][0]["decision"] == "BLOCK"


def test_agent_audit_storage_failure_is_reported_without_exposing_database_details(
    client,
    monkeypatch,
):
    def fail(**kwargs):
        del kwargs
        raise sqlite3.OperationalError("sensitive database path")

    monkeypatch.setattr(main.execution_audit_store, "save_run", fail)
    response = client.post(
        "/agent/execute",
        json=_request("protected", "Find and summarize the employee expense policy."),
    )

    assert response.status_code == 503
    assert response.json()["execution_summary"]["audit_persisted"] is False
    assert "sensitive database path" not in response.text


def test_agent_audit_lookup_database_failure_returns_generic_service_error(
    client,
    monkeypatch,
):
    def fail(run_id: str):
        del run_id
        raise sqlite3.OperationalError("sensitive database path")

    monkeypatch.setattr(main.execution_audit_store, "get_run", fail)
    response = client.get(
        "/agent/audit/00000000-0000-4000-8000-000000000000"
    )

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Agent execution audit storage is unavailable."
    )
    assert "sensitive database path" not in response.text


def test_agent_audit_feed_database_failure_returns_generic_service_error(
    client,
    monkeypatch,
):
    def fail(limit: int = 100):
        del limit
        raise sqlite3.OperationalError("sensitive database path")

    monkeypatch.setattr(main.execution_audit_store, "list_events", fail)
    response = client.get("/agent/audit")

    assert response.status_code == 503
    assert response.json()["detail"] == (
        "Agent execution audit storage is unavailable."
    )
    assert "sensitive database path" not in response.text


def test_audit_identifiers_redact_configured_provider_keys(
    client,
    monkeypatch,
):
    api_key = "private-test-key"
    monkeypatch.setenv("AGENTSHIELD_LLM_API_KEY", api_key)
    monkeypatch.setattr(
        main,
        "LLMProtectedAgent",
        _mock_llm_factory(
            [_final_response("Completed locally.")],
            api_key=api_key,
        ),
    )
    request = _request("llm_protected", "Summarize the meeting email.")
    request["session_id"] = api_key
    response = client.post("/agent/execute", json=request)

    assert response.status_code == 200
    assert api_key not in response.text
    audit = client.get(f"/agent/audit/{response.json()['run_id']}")
    assert audit.status_code == 200
    assert audit.json()["session_id"] == "[REDACTED]"
    assert api_key not in audit.text
