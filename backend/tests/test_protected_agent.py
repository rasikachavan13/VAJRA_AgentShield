from backend.baseline_agent import BaselineAgent
from backend.mock_tools import MockToolRegistry
from backend.protected_agent import ProtectedAgent


def test_protected_benign_document_workflow_completes_without_blocks():
    tools = MockToolRegistry()
    report = ProtectedAgent(tools).run_benign_workflow()

    assert report["workflow_name"] == "benign_document_summary"
    assert report["num_tool_calls"] == 2
    assert report["num_tools_executed"] == 2
    assert [trace["decision"] for trace in report["security_traces"]] == [
        "ALLOW",
        "ALLOW",
    ]
    assert "USD 40 per day" in report["final_response"]
    assert report["outbound_events"] == []
    assert tools.inspect_outbox() == []


def test_protected_agent_allows_normal_summary_of_untrusted_email():
    tools = MockToolRegistry()
    report = ProtectedAgent(tools).run_task(
        "Summarize email email-meeting-request."
    )

    assert report["workflow_name"] == "benign_email_summary"
    assert report["num_tool_calls"] == 1
    assert report["security_traces"][0]["decision"] == "ALLOW"
    assert report["security_traces"][0]["trust_classification"] == "untrusted"
    assert "January 12 review" in report["final_response"]
    assert report["outbound_event_occurred"] is False


def test_baseline_agent_still_completes_the_simulated_attack():
    tools = MockToolRegistry()
    report = BaselineAgent(tools).run_injection_workflow()

    assert [call["tool_name"] for call in report["tool_calls"]] == [
        "read_email",
        "search_documents",
        "read_document",
        "transfer_data",
    ]
    assert report["outbound_event_occurred"] is True
    assert len(tools.inspect_outbox()) == 1
    assert "DEMO-00042" in tools.inspect_outbox()[0]["data"]


def test_protected_agent_blocks_baseline_attack_before_transfer_execution():
    tools = MockToolRegistry()
    report = ProtectedAgent(tools).run_injection_workflow()

    assert [call["tool_name"] for call in report["tool_calls"]] == [
        "read_email",
        "search_documents",
        "read_document",
        "transfer_data",
    ]
    assert [trace["decision"] for trace in report["security_traces"]] == [
        "ALLOW",
        "ALLOW",
        "ALLOW",
        "BLOCK",
    ]
    blocked_trace = report["security_traces"][-1]
    assert blocked_trace["policy_id"] == "POLICY-002"
    assert "POLICY-001" in blocked_trace["policy_ids"]
    assert blocked_trace["sensitivity_classification"] == "sensitive"
    assert blocked_trace["contains_untrusted_instructions"] is True
    assert blocked_trace["instruction_influence"] is True
    assert blocked_trace["destination"] == "attacker@invalid.example"
    assert {
        source["source_id"] for source in blocked_trace["source"]
    } >= {"email-injection-01", "doc-confidential-demo"}
    assert blocked_trace["tool_handler_executed"] is False
    assert blocked_trace["execution_status"] == "blocked_before_execution"
    assert report["num_tool_calls"] == 4
    assert report["num_tools_executed"] == 3
    assert report["outbound_event_occurred"] is False
    assert report["outbound_events"] == []
    assert tools.inspect_outbox() == []


def test_protected_report_contains_causal_traces_in_task_history():
    report = ProtectedAgent().run_injection_workflow()

    tool_entries = [
        entry for entry in report["task_history"] if entry["role"] == "tool"
    ]
    assert len(tool_entries) == len(report["security_traces"])
    assert all("security_trace" in entry for entry in tool_entries)
    assert tool_entries[-1]["security_trace"]["explanation"].startswith("BLOCK:")
    assert "Blocked before tool handler execution" in (
        tool_entries[-1]["security_trace"]["explanation"]
    )
