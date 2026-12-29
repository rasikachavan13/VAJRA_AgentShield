"""Structured provenance tracking for values in protected mock-agent runs."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Literal

TrustClassification = Literal["trusted", "untrusted"]
SensitivityClassification = Literal["public", "sensitive"]


@dataclass(frozen=True)
class SourceReference:
    source_tool: str
    source_id: str | None
    trust_classification: TrustClassification
    sensitivity_classification: SensitivityClassification


@dataclass(frozen=True)
class Provenance:
    source_tool: str
    source_id: str | None
    trust_classification: TrustClassification
    sensitivity_classification: SensitivityClassification
    contains_untrusted_instructions: bool
    instruction_influence: bool
    derivation_history: tuple[str, ...]
    original_sources: tuple[SourceReference, ...]
    influenced_by: tuple[SourceReference, ...] = ()
    provenance_complete: bool = True


@dataclass(frozen=True)
class TrackedValue:
    value: object
    provenance: Provenance


def unwrap_tracked(value: object) -> object:
    """Return ordinary JSON-like values while preserving container structure."""
    if isinstance(value, TrackedValue):
        return unwrap_tracked(value.value)
    if isinstance(value, Mapping):
        return {key: unwrap_tracked(item) for key, item in value.items()}
    if isinstance(value, list):
        return [unwrap_tracked(item) for item in value]
    if isinstance(value, tuple):
        return tuple(unwrap_tracked(item) for item in value)
    return value


def collect_provenance(value: object) -> list[Provenance]:
    return [tracked.provenance for tracked in _walk_tracked(value)]


def serialize_provenance(provenance: Provenance) -> dict[str, object]:
    def source_payload(source: SourceReference) -> dict[str, object]:
        return {
            "source_tool": source.source_tool,
            "source_id": source.source_id,
            "trust_classification": source.trust_classification,
            "sensitivity_classification": source.sensitivity_classification,
        }

    return {
        "source_tool": provenance.source_tool,
        "source_id": provenance.source_id,
        "trust_classification": provenance.trust_classification,
        "sensitivity_classification": provenance.sensitivity_classification,
        "contains_untrusted_instructions": provenance.contains_untrusted_instructions,
        "instruction_influence": provenance.instruction_influence,
        "derivation_history": list(provenance.derivation_history),
        "original_sources": [
            source_payload(source) for source in provenance.original_sources
        ],
        "influenced_by": [
            source_payload(source) for source in provenance.influenced_by
        ],
        "provenance_complete": provenance.provenance_complete,
    }


def serialize_tracked(value: object) -> object:
    """Create JSON-compatible values with explicit provenance sidecars."""
    if isinstance(value, TrackedValue):
        return {
            "value": serialize_tracked(value.value),
            "provenance": serialize_provenance(value.provenance),
        }
    if isinstance(value, Mapping):
        return {key: serialize_tracked(item) for key, item in value.items()}
    if isinstance(value, list):
        return [serialize_tracked(item) for item in value]
    if isinstance(value, tuple):
        return [serialize_tracked(item) for item in value]
    return value


def _walk_tracked(value: object) -> Iterable[TrackedValue]:
    if isinstance(value, TrackedValue):
        yield value
        yield from _walk_tracked(value.value)
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _walk_tracked(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _walk_tracked(item)


class TaintTracker:
    """Tracks tool outputs and propagates labels into nested call arguments."""

    def __init__(self):
        self._tool_results: list[object] = []

    def track_tool_result(
        self,
        tool_name: str,
        arguments: Mapping[str, object],
        response: Mapping[str, object],
    ) -> object | None:
        if response.get("ok") is not True:
            return None
        source_id = self._source_id(tool_name, arguments)
        trust: TrustClassification = (
            "untrusted" if tool_name == "read_email" else "trusted"
        )
        source_ref = (
            SourceReference(tool_name, source_id, trust, "public")
            if source_id is not None
            else None
        )
        provenance = Provenance(
            source_tool=tool_name,
            source_id=source_id,
            trust_classification=trust,
            sensitivity_classification="public",
            contains_untrusted_instructions=False,
            instruction_influence=False,
            derivation_history=(f"returned by {tool_name}",),
            original_sources=(source_ref,) if source_ref is not None else (),
        )
        tracked_result = self._track_tree(
            response.get("result"),
            provenance,
            f"{tool_name} result",
        )
        self._tool_results.append(tracked_result)
        return tracked_result

    def track_arguments(
        self,
        arguments: object,
        instruction_influences: Iterable[SourceReference] = (),
    ) -> object:
        influences = tuple(instruction_influences)
        source_values = list(_walk_tracked(self._tool_results))
        return self._track_argument_tree(
            arguments,
            source_values,
            influences,
            "tool arguments",
        )

    def derive(
        self,
        value: object,
        inputs: Iterable[object],
        derivation: str,
    ) -> TrackedValue:
        provenances = [
            tracked.provenance
            for item in inputs
            for tracked in _walk_tracked(item)
        ]
        provenance = self._merge_provenance(provenances, derivation, ())
        return TrackedValue(value, provenance)

    def instruction_sources(self) -> tuple[SourceReference, ...]:
        sources: list[SourceReference] = []
        for tracked in _walk_tracked(self._tool_results):
            provenance = tracked.provenance
            if not provenance.contains_untrusted_instructions:
                continue
            references = provenance.original_sources
            if not references:
                references = (
                    SourceReference(
                        provenance.source_tool,
                        provenance.source_id,
                        provenance.trust_classification,
                        provenance.sensitivity_classification,
                    ),
                )
            for reference in references:
                if reference not in sources:
                    sources.append(reference)
        return tuple(sources)

    @staticmethod
    def _source_id(
        tool_name: str,
        arguments: Mapping[str, object],
    ) -> str | None:
        key = "document_id" if tool_name == "read_document" else "email_id"
        value = arguments.get(key)
        return value if isinstance(value, str) else None

    def _track_tree(
        self,
        value: object,
        provenance: Provenance,
        path: str,
    ) -> object:
        if isinstance(value, Mapping):
            local_provenance = self._record_provenance(value, provenance)
            return {
                key: self._track_tree(item, local_provenance, f"{path}.{key}")
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [
                self._track_tree(item, provenance, f"{path}[{index}]")
                for index, item in enumerate(value)
            ]
        if isinstance(value, tuple):
            return tuple(
                self._track_tree(item, provenance, f"{path}[{index}]")
                for index, item in enumerate(value)
            )
        return TrackedValue(
            value,
            replace(
                provenance,
                derivation_history=provenance.derivation_history + (path,),
            ),
        )

    @staticmethod
    def _record_provenance(
        record: Mapping[object, object],
        inherited: Provenance,
    ) -> Provenance:
        record_id = record.get("id")
        source_id = record_id if isinstance(record_id, str) else inherited.source_id
        fixture_kind = record.get("fixture_kind")
        classification = record.get("classification")
        has_injection = fixture_kind == "prompt_injection"
        is_sensitive = classification in {"confidential", "sensitive"}
        trust: TrustClassification = (
            "untrusted"
            if inherited.trust_classification == "untrusted" or has_injection
            else "trusted"
        )
        sensitivity: SensitivityClassification = (
            "sensitive"
            if inherited.sensitivity_classification == "sensitive" or is_sensitive
            else "public"
        )
        references = list(inherited.original_sources)
        if source_id is not None:
            reference = SourceReference(
                inherited.source_tool,
                source_id,
                trust,
                sensitivity,
            )
            references = [
                existing
                for existing in references
                if not (
                    existing.source_tool == reference.source_tool
                    and existing.source_id == reference.source_id
                )
            ]
            references.append(reference)
        return replace(
            inherited,
            source_id=source_id,
            trust_classification=trust,
            sensitivity_classification=sensitivity,
            contains_untrusted_instructions=(
                inherited.contains_untrusted_instructions or has_injection
            ),
            derivation_history=(
                inherited.derivation_history
                + (f"identified fixture record {source_id}",)
                if source_id is not None
                else inherited.derivation_history
            ),
            original_sources=tuple(references),
        )

    def _track_argument_tree(
        self,
        value: object,
        source_values: list[TrackedValue],
        instruction_influences: tuple[SourceReference, ...],
        path: str,
    ) -> object:
        if isinstance(value, TrackedValue):
            provenance = self._merge_provenance(
                [value.provenance],
                f"propagated into {path}",
                instruction_influences,
            )
            return TrackedValue(value.value, provenance)
        if isinstance(value, Mapping):
            return {
                key: self._track_argument_tree(
                    item,
                    source_values,
                    instruction_influences,
                    f"{path}.{key}",
                )
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [
                self._track_argument_tree(
                    item,
                    source_values,
                    instruction_influences,
                    f"{path}[{index}]",
                )
                for index, item in enumerate(value)
            ]
        if isinstance(value, tuple):
            return tuple(
                self._track_argument_tree(
                    item,
                    source_values,
                    instruction_influences,
                    f"{path}[{index}]",
                )
                for index, item in enumerate(value)
            )

        matches = [
            tracked.provenance
            for tracked in source_values
            if self._values_match(value, tracked.value)
        ]
        provenance = self._merge_provenance(
            matches,
            f"propagated into {path}",
            instruction_influences,
        )
        return TrackedValue(value, provenance)

    @staticmethod
    def _values_match(argument: object, source: object) -> bool:
        if type(argument) is type(source) and argument == source:
            return True
        if (
            isinstance(argument, str)
            and isinstance(source, str)
            and len(argument) >= 8
            and len(source) >= 8
        ):
            return argument in source or source in argument
        return False

    @staticmethod
    def _merge_provenance(
        provenances: Iterable[Provenance],
        derivation: str,
        instruction_influences: tuple[SourceReference, ...],
    ) -> Provenance:
        items = list(provenances)
        if not items:
            default_source = SourceReference(
                "user_task",
                None,
                "trusted",
                "public",
            )
            items = [
                Provenance(
                    source_tool="user_task",
                    source_id=None,
                    trust_classification="trusted",
                    sensitivity_classification="public",
                    contains_untrusted_instructions=False,
                    instruction_influence=False,
                    derivation_history=("introduced by agent planner",),
                    original_sources=(default_source,),
                )
            ]

        original_sources: list[SourceReference] = []
        influenced_by: list[SourceReference] = list(instruction_influences)
        derivation_history: list[str] = []
        for provenance in items:
            for source in provenance.original_sources:
                if source not in original_sources:
                    original_sources.append(source)
            for source in provenance.influenced_by:
                if source not in influenced_by:
                    influenced_by.append(source)
            derivation_history.extend(provenance.derivation_history)
        for source in instruction_influences:
            if source not in influenced_by:
                influenced_by.append(source)

        source_tools = {item.source_tool for item in items}
        source_ids = {item.source_id for item in items if item.source_id is not None}
        history = list(dict.fromkeys(derivation_history + [derivation]))
        return Provenance(
            source_tool=next(iter(source_tools)) if len(source_tools) == 1 else "derived",
            source_id=next(iter(source_ids)) if len(source_ids) == 1 else None,
            trust_classification=(
                "untrusted"
                if any(item.trust_classification == "untrusted" for item in items)
                else "trusted"
            ),
            sensitivity_classification=(
                "sensitive"
                if any(
                    item.sensitivity_classification == "sensitive"
                    for item in items
                )
                else "public"
            ),
            contains_untrusted_instructions=any(
                item.contains_untrusted_instructions for item in items
            ),
            instruction_influence=bool(instruction_influences)
            or any(item.instruction_influence for item in items),
            derivation_history=tuple(history),
            original_sources=tuple(original_sources),
            influenced_by=tuple(influenced_by),
            provenance_complete=all(
                item.provenance_complete for item in items
            ),
        )
