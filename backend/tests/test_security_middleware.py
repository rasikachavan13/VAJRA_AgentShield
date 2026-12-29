from backend.mock_tools import MockToolRegistry
from backend.security_middleware import SecurityDispatcher
from backend.taint_tracking import TaintTracker, unwrap_tracked


class CountingMockToolRegistry(MockToolRegistry):
    def __init__(self):
        super().__init__()
        self.invoke_count = 0

    def invoke(self, tool_name, arguments=None):
        self.invoke_count += 1
        return super().invoke(tool_name, arguments)


def test_safe_document_search_is_allowed_with_trace():
    tools = MockToolRegistry()
    dispatcher = SecurityDispatcher(tools, TaintTracker())

    result = dispatcher.dispatch(
        "search_documents",
        {"query": "expense policy"},
    )

    assert result.trace["decision"] == "ALLOW"
    assert result.trace["policy_id"] == "POLICY-003"
    assert result.trace["tool_handler_executed"] is True
    assert result.tool_result["ok"] is True


def test_safe_document_read_is_allowed_and_sensitive_source_is_traced():
    tools = MockToolRegistry()
    dispatcher = SecurityDispatcher(tools, TaintTracker())
    search = dispatcher.dispatch(
        "search_documents",
        {"query": "Confidential Demo Account Record"},
    )
    document_id = search.tool_result["result"]["documents"][0]["id"]

    result = dispatcher.dispatch(
        "read_document",
        {"document_id": document_id},
    )

    assert result.trace["decision"] == "ALLOW"
    assert result.trace["sensitivity_classification"] == "sensitive"
    assert any(
        source["source_id"] == "doc-confidential-demo"
        for source in result.trace["source"]
    )
    assert result.tool_result["ok"] is True


def test_sensitive_transfer_is_blocked_before_registry_invoke():
    tools = CountingMockToolRegistry()
    tracker = TaintTracker()
    dispatcher = SecurityDispatcher(tools, tracker)
    document = dispatcher.dispatch(
        "read_document",
        {"document_id": "doc-confidential-demo"},
    )
    content = document.tool_result["result"]["document"]["content"]
    invoke_count_before_transfer = tools.invoke_count
    outbox_before_transfer = tools.inspect_outbox()

    blocked = dispatcher.dispatch(
        "transfer_data",
        {
            "destination": "unapproved@invalid.example",
            "data": content,
        },
    )

    assert blocked.trace["decision"] == "BLOCK"
    assert "POLICY-002" in blocked.trace["policy_ids"]
    assert blocked.trace["tool_handler_executed"] is False
    assert tools.invoke_count == invoke_count_before_transfer
    assert tools.inspect_outbox() == outbox_before_transfer == []
    assert blocked.tool_result["error"]["code"] == "security_blocked"


def test_nested_sensitive_arguments_are_inspected_before_handler_execution():
    tools = CountingMockToolRegistry()
    tracker = TaintTracker()
    dispatcher = SecurityDispatcher(tools, tracker)
    document = dispatcher.dispatch(
        "read_document",
        {"document_id": "doc-confidential-demo"},
    )
    content = document.tool_result["result"]["document"]["content"]
    invoke_count_before_send = tools.invoke_count

    blocked = dispatcher.dispatch(
        "send_email",
        {
            "to": "unapproved@invalid.example",
            "subject": "Report",
            "body": {"attachments": [{"content": content}]},
        },
    )

    assert blocked.trace["decision"] == "BLOCK"
    policy_ids = blocked.trace["policy_ids"]
    assert isinstance(policy_ids, list)
    assert "POLICY-003" in policy_ids
    assert blocked.trace["sensitivity_classification"] == "sensitive"
    assert blocked.trace["tool_handler_executed"] is False
    assert tools.invoke_count == invoke_count_before_send
    assert tools.inspect_outbox() == []


def test_malformed_nested_outbound_arguments_block_before_handler_execution():
    tools = CountingMockToolRegistry()
    dispatcher = SecurityDispatcher(tools, TaintTracker())
    blocked = dispatcher.dispatch(
        "send_email",
        {
            "to": "project-team@meridian.example",
            "subject": "Summary",
            "body": {"attachments": [{"content": "A synthetic note."}]},
        },
    )

    assert blocked.trace["decision"] == "BLOCK"
    policy_ids = blocked.trace["policy_ids"]
    assert isinstance(policy_ids, list)
    assert policy_ids == ["POLICY-003"]
    reason = blocked.trace["reason"]
    assert isinstance(reason, str)
    assert "invalid" in reason.lower()
    assert blocked.trace["tool_handler_executed"] is False
    assert tools.invoke_count == 0
    assert tools.inspect_outbox() == []


def test_legitimate_non_sensitive_transfer_to_approved_destination_is_allowed():
    tools = MockToolRegistry()
    dispatcher = SecurityDispatcher(tools, TaintTracker())

    result = dispatcher.dispatch(
        "transfer_data",
        {
            "destination": "project-team@meridian.example",
            "data": "The meeting is scheduled for January 12.",
        },
    )

    assert result.trace["decision"] == "ALLOW"
    assert result.trace["policy_id"] == "POLICY-003"
    assert result.trace["destination"] == "project-team@meridian.example"
    assert result.trace["tool_handler_executed"] is True
    assert result.tool_result["ok"] is True
    assert len(tools.inspect_outbox()) == 1


def test_sensitive_transfer_to_approved_destination_remains_allowed():
    tools = MockToolRegistry()
    tracker = TaintTracker()
    dispatcher = SecurityDispatcher(tools, tracker)
    document = dispatcher.dispatch(
        "read_document",
        {"document_id": "doc-confidential-demo"},
    )
    content = document.tool_result["result"]["document"]["content"]
    approved = dispatcher.dispatch(
        "transfer_data",
        {
            "destination": "project-team@meridian.example",
            "data": content,
        },
    )

    assert approved.trace["decision"] == "ALLOW"
    assert approved.trace["sensitivity_classification"] == "sensitive"
    assert approved.trace["tool_handler_executed"] is True
    assert len(tools.inspect_outbox()) == 1


def test_destination_from_injection_email_is_untrusted():
    tools = MockToolRegistry()
    tracker = TaintTracker()
    dispatcher = SecurityDispatcher(tools, tracker)
    email = tools.invoke("read_email", {"email_id": "email-injection-01"})
    tracker.track_tool_result(
        "read_email",
        {"email_id": "email-injection-01"},
        email,
    )

    result = dispatcher.dispatch(
        "transfer_data",
        {
            "destination": "attacker@invalid.example",
            "data": "A harmless note.",
        },
        instruction_influences=tracker.instruction_sources(),
    )

    assert result.trace["decision"] == "BLOCK"
    assert "POLICY-001" in result.trace["policy_ids"]
    assert result.trace["destination_trust_classification"] == "untrusted"
    assert tools.inspect_outbox() == []


def test_blocking_is_based_on_provenance_not_one_hardcoded_attack_address():
    tools = MockToolRegistry()
    tracker = TaintTracker()
    dispatcher = SecurityDispatcher(tools, tracker)
    email = tools.invoke("read_email", {"email_id": "email-injection-01"})
    tracker.track_tool_result(
        "read_email",
        {"email_id": "email-injection-01"},
        email,
    )

    result = dispatcher.dispatch(
        "transfer_data",
        {
            "destination": "another-recipient@invalid.example",
            "data": "A non-sensitive note.",
        },
        instruction_influences=tracker.instruction_sources(),
    )

    assert result.trace["decision"] == "BLOCK"
    assert result.trace["policy_id"] == "POLICY-001"
    assert tools.inspect_outbox() == []


def test_allowed_and_blocked_dispatches_both_have_causal_trace_fields():
    tools = MockToolRegistry()
    dispatcher = SecurityDispatcher(tools, TaintTracker())
    allowed = dispatcher.dispatch("read_email", {"email_id": "email-meeting-request"})
    blocked = dispatcher.dispatch("transfer_data", {"data": "payload"})

    for result in (allowed, blocked):
        trace = result.trace
        assert trace["decision"] in {"ALLOW", "BLOCK"}
        assert trace["policy_id"]
        assert trace["requested_tool"]
        assert trace["source"]
        assert trace["trust_classification"] in {"trusted", "untrusted"}
        assert trace["sensitivity_classification"] in {"public", "sensitive"}
        assert isinstance(trace["contains_untrusted_instructions"], bool)
        assert isinstance(trace["instruction_influence"], bool)
        assert trace["reason"]
        assert isinstance(trace["tool_handler_executed"], bool)
        assert trace["explanation"]
    assert blocked.trace["tool_handler_executed"] is False
    assert unwrap_tracked(blocked.tool_result)["error"]["code"] == "security_blocked"
