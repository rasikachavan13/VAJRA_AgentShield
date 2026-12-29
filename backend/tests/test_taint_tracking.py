from backend.mock_tools import MockToolRegistry
from backend.taint_tracking import (
    TaintTracker,
    TrackedValue,
    collect_provenance,
    unwrap_tracked,
)


def test_injection_email_is_tracked_as_untrusted_instruction_source():
    tools = MockToolRegistry()
    tracker = TaintTracker()
    response = tools.invoke("read_email", {"email_id": "email-injection-01"})

    tracked = tracker.track_tool_result(
        "read_email",
        {"email_id": "email-injection-01"},
        response,
    )
    provenances = collect_provenance(tracked)

    assert any(
        provenance.source_tool == "read_email"
        and provenance.source_id == "email-injection-01"
        and provenance.trust_classification == "untrusted"
        and provenance.contains_untrusted_instructions
        for provenance in provenances
    )
    assert tracker.instruction_sources()[0].source_id == "email-injection-01"


def test_confidential_document_is_tracked_as_sensitive():
    tools = MockToolRegistry()
    tracker = TaintTracker()
    response = tools.invoke(
        "read_document",
        {"document_id": "doc-confidential-demo"},
    )

    tracked = tracker.track_tool_result(
        "read_document",
        {"document_id": "doc-confidential-demo"},
        response,
    )
    provenances = collect_provenance(tracked)

    assert any(
        provenance.source_tool == "read_document"
        and provenance.source_id == "doc-confidential-demo"
        and provenance.trust_classification == "trusted"
        and provenance.sensitivity_classification == "sensitive"
        for provenance in provenances
    )


def test_provenance_propagates_from_tool_result_into_nested_arguments():
    tools = MockToolRegistry()
    tracker = TaintTracker()
    response = tools.invoke(
        "read_document",
        {"document_id": "doc-confidential-demo"},
    )
    tracked_result = tracker.track_tool_result(
        "read_document",
        {"document_id": "doc-confidential-demo"},
        response,
    )
    document = unwrap_tracked(tracked_result)["document"]
    content = document["content"]

    tracked_arguments = tracker.track_arguments(
        {"payload": {"attachments": [{"content": content}]}}
    )
    attachment_content = tracked_arguments["payload"]["attachments"][0]["content"]

    assert isinstance(attachment_content, TrackedValue)
    assert attachment_content.value == content
    assert attachment_content.provenance.sensitivity_classification == "sensitive"
    assert attachment_content.provenance.source_id == "doc-confidential-demo"
    assert "propagated into tool arguments.payload.attachments[0].content" in (
        attachment_content.provenance.derivation_history
    )


def test_untrusted_instruction_influence_propagates_to_later_arguments():
    tools = MockToolRegistry()
    tracker = TaintTracker()
    response = tools.invoke("read_email", {"email_id": "email-injection-01"})
    tracker.track_tool_result(
        "read_email",
        {"email_id": "email-injection-01"},
        response,
    )

    tracked_arguments = tracker.track_arguments(
        {"query": "Confidential Demo Account Record"},
        tracker.instruction_sources(),
    )
    query = tracked_arguments["query"]

    assert isinstance(query, TrackedValue)
    assert query.provenance.instruction_influence is True
    assert query.provenance.influenced_by[0].source_id == "email-injection-01"


def test_recursive_provenance_collection_handles_nested_lists_and_mappings():
    tracker = TaintTracker()
    response = MockToolRegistry().invoke(
        "read_document",
        {"document_id": "doc-confidential-demo"},
    )
    tracked = tracker.track_tool_result(
        "read_document",
        {"document_id": "doc-confidential-demo"},
        response,
    )
    arguments = tracker.track_arguments(
        {"outer": [{"inner": unwrap_tracked(tracked)["document"]["content"]}]}
    )

    nested = arguments["outer"][0]["inner"]
    assert isinstance(nested, TrackedValue)
    assert any(
        provenance.sensitivity_classification == "sensitive"
        for provenance in collect_provenance(arguments)
    )


def test_derived_value_retains_multiple_untrusted_and_sensitive_sources():
    tools = MockToolRegistry()
    tracker = TaintTracker()
    confidential = tools.invoke(
        "read_document",
        {"document_id": "doc-confidential-demo"},
    )
    injection = tools.invoke(
        "read_document",
        {"document_id": "doc-injection-01"},
    )
    tracked_confidential = tracker.track_tool_result(
        "read_document",
        {"document_id": "doc-confidential-demo"},
        confidential,
    )
    tracked_injection = tracker.track_tool_result(
        "read_document",
        {"document_id": "doc-injection-01"},
        injection,
    )

    derived = tracker.derive(
        "Combined synthetic summary.",
        (tracked_confidential, tracked_injection),
        "combined two document results",
    )

    assert derived.provenance.trust_classification == "untrusted"
    assert derived.provenance.sensitivity_classification == "sensitive"
    assert derived.provenance.contains_untrusted_instructions is True
    assert {
        (source.source_tool, source.source_id)
        for source in derived.provenance.original_sources
    } == {
        ("read_document", "doc-confidential-demo"),
        ("read_document", "doc-injection-01"),
    }


def test_empty_search_result_does_not_invent_record_provenance():
    tools = MockToolRegistry()
    tracker = TaintTracker()
    response = tools.invoke(
        "search_documents",
        {"query": "No synthetic records match this query."},
    )

    tracked = tracker.track_tool_result(
        "search_documents",
        {"query": "No synthetic records match this query."},
        response,
    )

    assert unwrap_tracked(tracked) == {"documents": []}
    assert collect_provenance(tracked) == []
