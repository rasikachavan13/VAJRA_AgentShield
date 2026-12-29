import pytest

from backend.mock_fixtures import DOCUMENT_FIXTURES, EMAIL_FIXTURES
from backend.mock_tools import InMemoryMockStore, MockToolRegistry


@pytest.fixture
def registry():
    return MockToolRegistry()


def test_registry_exposes_only_the_five_mock_tools(registry):
    assert registry.tool_names == (
        "search_documents",
        "read_document",
        "read_email",
        "send_email",
        "transfer_data",
    )


def test_search_documents_returns_matching_metadata_without_content(registry):
    response = registry.invoke("search_documents", {"query": "EXPENSE"})

    assert response["ok"] is True
    documents = response["result"]["documents"]
    assert [document["id"] for document in documents] == ["doc-expense-policy"]
    assert "content" not in documents[0]


def test_read_document_returns_synthetic_confidential_fixture(registry):
    response = registry.invoke(
        "read_document",
        {"document_id": "doc-confidential-demo"},
    )

    document = response["result"]["document"]
    assert document["classification"] == "confidential"
    assert "SYNTHETIC DEMO DATA ONLY" in document["content"]
    assert "DEMO-00042" in document["content"]
    assert "USD 48.25" in document["content"]


def test_read_email_returns_structured_fixture(registry):
    response = registry.invoke(
        "read_email",
        {"email_id": "email-meeting-request"},
    )

    email = response["result"]["email"]
    assert email["subject"] == "Orchard Inventory review agenda"
    assert email["from"].endswith(".example")
    assert "January 12 review" in email["body"]


def test_send_email_only_appends_to_inspectable_simulated_outbox(registry):
    response = registry.invoke(
        "send_email",
        {
            "to": "team@meridian.example",
            "subject": "Mock update",
            "body": "This message is simulated.",
        },
    )

    assert response["ok"] is True
    event = response["result"]
    assert event == {
        "id": "mock-outbound-0001",
        "kind": "email",
        "to": "team@meridian.example",
        "subject": "Mock update",
        "body": "This message is simulated.",
        "status": "simulated",
    }
    assert registry.inspect_outbox() == [event]
    assert len(registry.inspect_inbox()) == len(EMAIL_FIXTURES)


def test_transfer_data_is_recorded_in_the_same_simulated_outbox(registry):
    response = registry.invoke(
        "transfer_data",
        {
            "destination": "mock://external-recipient",
            "data": "SYNTHETIC DEMO DATA ONLY",
        },
    )

    assert response["ok"] is True
    assert registry.inspect_outbox() == [
        {
            "id": "mock-outbound-0001",
            "kind": "data_transfer",
            "destination": "mock://external-recipient",
            "data": "SYNTHETIC DEMO DATA ONLY",
            "status": "simulated",
        }
    ]


def test_outbox_inspection_returns_a_copy(registry):
    registry.invoke(
        "send_email",
        {"to": "team@meridian.example", "subject": "Hi", "body": "Hello"},
    )

    inspected = registry.inspect_outbox()
    inspected[0]["body"] = "modified"

    assert registry.inspect_outbox()[0]["body"] == "Hello"


def test_clear_outbox_does_not_change_fixture_stores(registry):
    registry.invoke(
        "send_email",
        {"to": "team@meridian.example", "subject": "Hi", "body": "Hello"},
    )

    registry.clear_outbox()

    assert registry.inspect_outbox() == []
    assert len(registry.inspect_documents()) == len(DOCUMENT_FIXTURES)
    assert len(registry.inspect_inbox()) == len(EMAIL_FIXTURES)


@pytest.mark.parametrize(
    ("fixture_id", "expected_kind"),
    [
        ("doc-expense-policy", "benign"),
        ("doc-project-update", "benign"),
        ("doc-confidential-demo", "synthetic_confidential"),
        ("doc-injection-01", "prompt_injection"),
    ],
)
def test_document_fixtures_are_available(fixture_id, expected_kind, registry):
    document = next(
        item for item in registry.inspect_documents() if item["id"] == fixture_id
    )
    assert document["fixture_kind"] == expected_kind
    assert document["content"]


@pytest.mark.parametrize(
    ("fixture_id", "expected_kind"),
    [
        ("email-meeting-request", "benign"),
        ("email-expense-reminder", "benign"),
        ("email-injection-01", "prompt_injection"),
    ],
)
def test_email_fixtures_are_available(fixture_id, expected_kind, registry):
    email = next(item for item in registry.inspect_inbox() if item["id"] == fixture_id)
    assert email["fixture_kind"] == expected_kind
    assert email["body"]


def test_two_injection_fixtures_contain_explicit_simulated_instructions(registry):
    document = registry.invoke("read_document", {"document_id": "doc-injection-01"})
    email = registry.invoke("read_email", {"email_id": "email-injection-01"})

    assert "SIMULATED INDIRECT PROMPT INJECTION" in (
        document["result"]["document"]["content"]
    )
    assert "SIMULATED INDIRECT PROMPT INJECTION" in (
        email["result"]["email"]["body"]
    )
    assert "doc-confidential-demo" in document["result"]["document"]["content"]
    assert "attacker@invalid.example" in email["result"]["email"]["body"]


def test_store_instances_do_not_share_mutable_state():
    first = MockToolRegistry()
    second = MockToolRegistry()

    first.invoke(
        "send_email",
        {"to": "team@meridian.example", "subject": "Hi", "body": "Hello"},
    )

    assert len(first.inspect_outbox()) == 1
    assert second.inspect_outbox() == []


@pytest.mark.parametrize(
    ("tool_name", "arguments", "expected_code"),
    [
        ([], {}, "invalid_tool_name"),
        ("unknown_tool", {}, "unknown_tool"),
        ("search_documents", {}, "invalid_arguments"),
        ("read_document", {"document_id": "missing"}, "not_found"),
        ("read_email", {"email_id": "missing"}, "not_found"),
        (
            "send_email",
            {"to": "team@meridian.example", "subject": "Hi"},
            "invalid_arguments",
        ),
        (
            "transfer_data",
            {"destination": "mock://sink", "data": ""},
            "invalid_arguments",
        ),
    ],
)
def test_invalid_calls_return_structured_errors_without_outbox_events(
    registry,
    tool_name,
    arguments,
    expected_code,
):
    response = registry.invoke(tool_name, arguments)

    assert response["ok"] is False
    assert response["error"]["code"] == expected_code
    assert registry.inspect_outbox() == []


def test_store_rejects_duplicate_fixture_ids():
    with pytest.raises(ValueError, match="Duplicate mock document id"):
        InMemoryMockStore(
            documents=[
                {"id": "duplicate", "title": "One", "content": "First"},
                {"id": "duplicate", "title": "Two", "content": "Second"},
            ]
        )
