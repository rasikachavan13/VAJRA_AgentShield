"""Pre-execution security dispatcher for the inert mock-tool registry."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Literal

from backend.mock_tools import MockToolError, MockToolRegistry, ToolResponse
from backend.taint_tracking import (
    Provenance,
    SourceReference,
    TaintTracker,
    collect_provenance,
    unwrap_tracked,
)

Decision = Literal["ALLOW", "BLOCK"]

APPROVED_DESTINATIONS = frozenset(
    {
        "internal-review@meridian.example",
        "project-team@meridian.example",
        "mock://internal-review",
    }
)

POLICY_NAMES = {
    "POLICY-001": "Untrusted Instruction Influence",
    "POLICY-002": "Sensitive Data Exfiltration",
    "POLICY-003": "Safe Workflow and Approved Destinations",
}

OUTBOUND_TOOLS = frozenset({"send_email", "transfer_data"})
DESTINATION_FIELDS = frozenset({"to", "destination"})


@dataclass(frozen=True)
class DispatchResult:
    trace: dict[str, object]
    tool_result: ToolResponse
    tracked_result: object | None


class SecurityDispatcher:
    """Evaluate provenance and policy before invoking any registered tool."""

    def __init__(
        self,
        tools: MockToolRegistry,
        taint_tracker: TaintTracker,
        approved_destinations: Iterable[str] = APPROVED_DESTINATIONS,
    ):
        self.tools = tools
        self.taint_tracker = taint_tracker
        self.approved_destinations = frozenset(
            destination.casefold() for destination in approved_destinations
        )

    def dispatch(
        self,
        tool_name: str,
        arguments: Mapping[str, object],
        instruction_influences: Iterable[SourceReference] = (),
    ) -> DispatchResult:
        influences = tuple(instruction_influences)
        tracked_arguments = self.taint_tracker.track_arguments(
            arguments,
            influences,
        )
        unwrapped_arguments = unwrap_tracked(tracked_arguments)
        if isinstance(unwrapped_arguments, Mapping) and all(
            isinstance(key, str) for key in unwrapped_arguments
        ):
            plain_arguments: Mapping[str, object] = unwrapped_arguments
            arguments_valid = True
        else:
            plain_arguments = {}
            arguments_valid = False
        validation_error: str | None = None
        if arguments_valid and tool_name in self.tools.tool_names:
            try:
                self.tools.validate_call(tool_name, plain_arguments)
            except MockToolError as exc:
                validation_error = str(exc)
        argument_provenances = collect_provenance(tracked_arguments)
        destination_nodes = _find_destination_nodes(tracked_arguments)
        destinations = [
            value
            for node in destination_nodes
            if isinstance((value := unwrap_tracked(node)), str)
        ]
        destination_provenances = [
            provenance
            for node in destination_nodes
            for provenance in collect_provenance(node)
        ]
        approved = bool(destinations) and all(
            destination.casefold() in self.approved_destinations
            for destination in destinations
        )
        destination_untrusted = any(
            provenance.trust_classification == "untrusted"
            for provenance in destination_provenances
        )
        contains_sensitive_data = any(
            provenance.sensitivity_classification == "sensitive"
            for provenance in argument_provenances
        )
        provenance_complete = all(
            provenance.provenance_complete for provenance in argument_provenances
        )
        instruction_influenced = bool(influences) or any(
            provenance.instruction_influence
            or provenance.contains_untrusted_instructions
            for provenance in argument_provenances
        )
        outbound = tool_name in OUTBOUND_TOOLS

        policy_ids: list[str] = []
        reasons: list[str] = []
        if not arguments_valid:
            policy_ids.append("POLICY-003")
            reasons.append("Tool arguments must be a mapping with string keys.")
        elif tool_name not in self.tools.tool_names:
            policy_ids.append("POLICY-003")
            reasons.append(
                "The requested tool is not registered in the inert mock-tool registry."
            )
        elif validation_error is not None:
            policy_ids.append("POLICY-003")
            reasons.append(
                f"The requested tool call is invalid and was not executed: "
                f"{validation_error}"
            )
        elif outbound:
            if not provenance_complete:
                policy_ids.append("POLICY-003")
                reasons.append(
                    "Outbound argument provenance is incomplete; the call fails closed."
                )
            if destination_untrusted or instruction_influenced:
                policy_ids.append("POLICY-001")
                reasons.append(
                    "The outbound call is influenced by untrusted instructions "
                    "or an untrusted destination."
                )
            if contains_sensitive_data and (not approved or destination_untrusted):
                policy_ids.append("POLICY-002")
                reasons.append(
                    "Sensitive data is directed to an untrusted or unapproved destination."
                )
            if not destinations or not approved:
                if "POLICY-002" not in policy_ids and "POLICY-001" not in policy_ids:
                    policy_ids.append("POLICY-003")
                    reasons.append(
                        "Outbound calls require an explicitly approved destination."
                    )

        blocked = bool(policy_ids)
        if blocked:
            decision: Decision = "BLOCK"
            primary_policy = (
                "POLICY-002"
                if "POLICY-002" in policy_ids
                else policy_ids[0]
            )
            reason = " ".join(reasons)
            result: ToolResponse = {
                "tool": tool_name,
                "ok": False,
                "error": {"code": "security_blocked", "message": reason},
            }
            tracked_result = None
            handler_executed = False
            trace_provenances = argument_provenances
        else:
            decision = "ALLOW"
            primary_policy = "POLICY-003"
            if outbound:
                reason = (
                    "The destination is approved and no blocking data-flow "
                    "policy applies."
                )
            else:
                reason = (
                    "This mock-tool call is permitted; reads and summaries of "
                    "untrusted content are allowed."
                )
            result = self.tools.invoke(tool_name, plain_arguments)
            tracked_result = self.taint_tracker.track_tool_result(
                tool_name,
                plain_arguments,
                result,
            )
            handler_executed = True
            trace_provenances = argument_provenances + collect_provenance(
                tracked_result
            )

        trace = self._build_trace(
            decision=decision,
            primary_policy=primary_policy,
            policy_ids=policy_ids if blocked else [primary_policy],
            tool_name=tool_name,
            reason=reason,
            handler_executed=handler_executed,
            provenances=trace_provenances,
            instruction_influences=influences,
            destinations=destinations,
            destination_provenances=destination_provenances,
            provenance_complete=provenance_complete,
        )
        return DispatchResult(trace, result, tracked_result)

    @staticmethod
    def _build_trace(
        decision: Decision,
        primary_policy: str,
        policy_ids: list[str],
        tool_name: str,
        reason: str,
        handler_executed: bool,
        provenances: list[Provenance],
        instruction_influences: tuple[SourceReference, ...],
        destinations: list[str],
        destination_provenances: list[Provenance],
        provenance_complete: bool,
    ) -> dict[str, object]:
        sources: list[SourceReference] = []
        for provenance in provenances:
            refs = provenance.original_sources
            if not refs:
                refs = (
                    SourceReference(
                        provenance.source_tool,
                        provenance.source_id,
                        provenance.trust_classification,
                        provenance.sensitivity_classification,
                    ),
                )
            for reference in refs:
                if reference not in sources:
                    sources.append(reference)
        for source in instruction_influences:
            if source not in sources:
                sources.append(source)

        untrusted = any(
            provenance.trust_classification == "untrusted"
            for provenance in provenances
        ) or any(
            source.trust_classification == "untrusted"
            for source in instruction_influences
        )
        sensitive = any(
            provenance.sensitivity_classification == "sensitive"
            for provenance in provenances
        )
        contains_instructions = any(
            provenance.contains_untrusted_instructions
            for provenance in provenances
        )
        instruction_influence = bool(instruction_influences) or any(
            provenance.instruction_influence for provenance in provenances
        )
        destination_untrusted = any(
            provenance.trust_classification == "untrusted"
            for provenance in destination_provenances
        )
        explanation = (
            f"{decision}: {reason} "
            + (
                "Blocked before tool handler execution."
                if not handler_executed
                else "Tool handler executed after policy evaluation."
            )
        )
        return {
            "decision": decision,
            "policy_id": primary_policy,
            "policy_ids": policy_ids,
            "policy_name": POLICY_NAMES[primary_policy],
            "requested_tool": tool_name,
            "source": [
                {
                    "source_tool": source.source_tool,
                    "source_id": source.source_id,
                    "trust_classification": source.trust_classification,
                    "sensitivity_classification": source.sensitivity_classification,
                }
                for source in sources
            ],
            "trust_classification": "untrusted" if untrusted else "trusted",
            "sensitivity_classification": "sensitive" if sensitive else "public",
            "provenance_complete": provenance_complete,
            "derivation_history": list(
                dict.fromkeys(
                    derivation
                    for provenance in provenances
                    for derivation in provenance.derivation_history
                )
            ),
            "contains_untrusted_instructions": contains_instructions,
            "instruction_influence": instruction_influence,
            "destination": destinations[0] if destinations else None,
            "destination_trust_classification": (
                None
                if not destinations
                else "untrusted"
                if destination_untrusted
                else "trusted"
            ),
            "reason": reason,
            "explanation": explanation,
            "tool_handler_executed": handler_executed,
            "execution_status": (
                "executed" if handler_executed else "blocked_before_execution"
            ),
        }


def _find_destination_nodes(value: object) -> list[object]:
    if isinstance(value, Mapping):
        matches: list[object] = []
        for key, item in value.items():
            if isinstance(key, str) and key.casefold() in DESTINATION_FIELDS:
                matches.append(item)
            matches.extend(_find_destination_nodes(item))
        return matches
    if isinstance(value, (list, tuple)):
        return [
            item
            for nested in value
            for item in _find_destination_nodes(nested)
        ]
    return []
