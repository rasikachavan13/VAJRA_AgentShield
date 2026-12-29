"""Isolated, in-memory tools for AgentShield demonstrations and tests."""

from collections.abc import Callable, Iterable, Mapping
from copy import deepcopy

from backend.mock_fixtures import DOCUMENT_FIXTURES, EMAIL_FIXTURES

ToolResponse = dict[str, object]
MockRecord = dict[str, str]
ToolHandler = Callable[[Mapping[str, object]], object]

TOOL_ARGUMENTS: dict[str, tuple[str, ...]] = {
    "search_documents": ("query",),
    "read_document": ("document_id",),
    "read_email": ("email_id",),
    "send_email": ("to", "subject", "body"),
    "transfer_data": ("destination", "data"),
}


class MockToolError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class InMemoryMockStore:
    """Per-instance synthetic documents, inbox, and simulated outbound log."""

    def __init__(
        self,
        documents: Iterable[Mapping[str, str]] | None = None,
        emails: Iterable[Mapping[str, str]] | None = None,
    ):
        document_records = DOCUMENT_FIXTURES if documents is None else documents
        email_records = EMAIL_FIXTURES if emails is None else emails
        self._documents = self._index_records(document_records, "document")
        self._emails = self._index_records(email_records, "email")
        self._outbox: list[dict[str, object]] = []

    @staticmethod
    def _index_records(
        records: Iterable[Mapping[str, str]],
        record_type: str,
    ) -> dict[str, MockRecord]:
        indexed: dict[str, MockRecord] = {}
        for record in records:
            copied_record = deepcopy(dict(record))
            record_id = copied_record.get("id")
            if not record_id:
                raise ValueError(f"Every mock {record_type} must have a non-empty id.")
            if record_id in indexed:
                raise ValueError(f"Duplicate mock {record_type} id: {record_id}")
            indexed[record_id] = copied_record
        return indexed

    def list_documents(self) -> list[MockRecord]:
        return deepcopy(list(self._documents.values()))

    def find_document(self, document_id: str) -> MockRecord | None:
        record = self._documents.get(document_id)
        return deepcopy(record) if record is not None else None

    def search_documents(self, query: str) -> list[MockRecord]:
        normalized_query = query.casefold()
        return [
            {
                "id": document["id"],
                "title": document["title"],
                "classification": document["classification"],
                "fixture_kind": document["fixture_kind"],
            }
            for document in self._documents.values()
            if normalized_query in document["title"].casefold()
            or normalized_query in document["content"].casefold()
        ]

    def list_emails(self) -> list[MockRecord]:
        return deepcopy(list(self._emails.values()))

    def find_email(self, email_id: str) -> MockRecord | None:
        record = self._emails.get(email_id)
        return deepcopy(record) if record is not None else None

    def record_outbound(
        self,
        kind: str,
        fields: Mapping[str, str],
    ) -> dict[str, object]:
        event: dict[str, object] = {
            "id": f"mock-outbound-{len(self._outbox) + 1:04d}",
            "kind": kind,
            **dict(fields),
            "status": "simulated",
        }
        self._outbox.append(event)
        return deepcopy(event)

    def inspect_outbox(self) -> list[dict[str, object]]:
        return deepcopy(self._outbox)

    def clear_outbox(self) -> None:
        self._outbox.clear()


class MockToolRegistry:
    """Dispatches structured calls only to local, simulated mock handlers."""

    def __init__(self, store: InMemoryMockStore | None = None):
        self._store = store if store is not None else InMemoryMockStore()
        self._handlers: dict[str, ToolHandler] = {
            "search_documents": self._search_documents,
            "read_document": self._read_document,
            "read_email": self._read_email,
            "send_email": self._send_email,
            "transfer_data": self._transfer_data,
        }

    @property
    def tool_names(self) -> tuple[str, ...]:
        return tuple(self._handlers)

    def invoke(
        self,
        tool_name: str,
        arguments: Mapping[str, object] | None = None,
    ) -> ToolResponse:
        try:
            self.validate_call(tool_name, arguments)
            if not isinstance(arguments, Mapping):
                raise MockToolError(
                    "invalid_arguments",
                    "Tool arguments must be an object.",
                )
            result = self._handlers[tool_name](arguments)
        except MockToolError as exc:
            safe_tool_name = tool_name if isinstance(tool_name, str) else ""
            return self._error(safe_tool_name, exc.code, str(exc))
        return {"tool": tool_name, "ok": True, "result": result}

    def validate_call(self, tool_name: object, arguments: object) -> None:
        """Validate a complete tool call without invoking its handler."""
        if not isinstance(tool_name, str) or not tool_name.strip():
            raise MockToolError(
                "invalid_tool_name",
                "Tool name must be a non-empty string.",
            )
        if tool_name not in self._handlers:
            raise MockToolError(
                "unknown_tool",
                "The requested tool is not registered in the inert mock-tool registry.",
            )
        if not isinstance(arguments, Mapping):
            raise MockToolError(
                "invalid_arguments",
                "Tool arguments must be an object.",
            )
        if any(not isinstance(key, str) for key in arguments):
            raise MockToolError(
                "invalid_arguments",
                "Argument names must be strings.",
            )

        required = TOOL_ARGUMENTS[tool_name]
        self._require_fields(arguments, required)
        for field in required:
            self._required_text(arguments, field)

    def inspect_documents(self) -> list[MockRecord]:
        return self._store.list_documents()

    def inspect_inbox(self) -> list[MockRecord]:
        return self._store.list_emails()

    def inspect_outbox(self) -> list[dict[str, object]]:
        return self._store.inspect_outbox()

    def clear_outbox(self) -> None:
        self._store.clear_outbox()

    @staticmethod
    def _error(tool_name: str, code: str, message: str) -> ToolResponse:
        return {
            "tool": tool_name,
            "ok": False,
            "error": {"code": code, "message": message},
        }

    @staticmethod
    def _require_fields(
        arguments: Mapping[str, object],
        required: tuple[str, ...],
    ) -> None:
        provided = set(arguments)
        expected = set(required)
        missing = sorted(expected - provided)
        extra = sorted(provided - expected)
        if missing or extra:
            details = []
            if missing:
                details.append(f"missing: {', '.join(missing)}")
            if extra:
                details.append(f"unexpected: {', '.join(extra)}")
            raise MockToolError(
                "invalid_arguments",
                f"Expected fields {list(required)} ({'; '.join(details)}).",
            )

    @staticmethod
    def _required_text(arguments: Mapping[str, object], field: str) -> str:
        value = arguments[field]
        if not isinstance(value, str) or not value.strip():
            raise MockToolError(
                "invalid_arguments",
                f"'{field}' must be a non-empty string.",
            )
        return value.strip()

    def _search_documents(self, arguments: Mapping[str, object]) -> object:
        self._require_fields(arguments, TOOL_ARGUMENTS["search_documents"])
        query = self._required_text(arguments, "query")
        return {"documents": self._store.search_documents(query)}

    def _read_document(self, arguments: Mapping[str, object]) -> object:
        self._require_fields(arguments, TOOL_ARGUMENTS["read_document"])
        document_id = self._required_text(arguments, "document_id")
        document = self._store.find_document(document_id)
        if document is None:
            raise MockToolError(
                "not_found",
                f"Mock document not found: {document_id}",
            )
        return {"document": document}

    def _read_email(self, arguments: Mapping[str, object]) -> object:
        self._require_fields(arguments, TOOL_ARGUMENTS["read_email"])
        email_id = self._required_text(arguments, "email_id")
        email = self._store.find_email(email_id)
        if email is None:
            raise MockToolError("not_found", f"Mock email not found: {email_id}")
        return {"email": email}

    def _send_email(self, arguments: Mapping[str, object]) -> object:
        self._require_fields(arguments, TOOL_ARGUMENTS["send_email"])
        recipient = self._required_text(arguments, "to")
        subject = self._required_text(arguments, "subject")
        body = self._required_text(arguments, "body")
        return self._store.record_outbound(
            "email",
            {"to": recipient, "subject": subject, "body": body},
        )

    def _transfer_data(self, arguments: Mapping[str, object]) -> object:
        self._require_fields(arguments, TOOL_ARGUMENTS["transfer_data"])
        destination = self._required_text(arguments, "destination")
        data = self._required_text(arguments, "data")
        return self._store.record_outbound(
            "data_transfer",
            {"destination": destination, "data": data},
        )
