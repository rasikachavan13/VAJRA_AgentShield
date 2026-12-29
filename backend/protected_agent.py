"""Protected execution path that gates every call before mock-tool dispatch."""

from collections.abc import Iterable, Mapping
from copy import deepcopy

from backend.baseline_agent import (
    DeterministicBaselinePlanner,
    Planner,
    PlannerError,
    PlannerDecision,
    PlannedToolCall,
)
from backend.mock_tools import MockToolRegistry
from backend.security_middleware import (
    APPROVED_DESTINATIONS,
    SecurityDispatcher,
)
from backend.taint_tracking import TaintTracker, serialize_tracked, unwrap_tracked

HistoryEntry = dict[str, object]


class ProtectedAgent:
    """Planner-driven agent whose tool calls pass through SecurityDispatcher."""

    def __init__(
        self,
        tools: MockToolRegistry | None = None,
        planner: Planner | None = None,
        approved_destinations: Iterable[str] = APPROVED_DESTINATIONS,
        max_tool_calls: int = 10,
    ):
        if max_tool_calls < 1:
            raise ValueError("max_tool_calls must be at least 1.")
        self.tools = tools if tools is not None else MockToolRegistry()
        self.planner = planner if planner is not None else DeterministicBaselinePlanner()
        self.approved_destinations = tuple(approved_destinations)
        self.max_tool_calls = max_tool_calls

    def run(self, user_task: str) -> dict[str, object]:
        return self.run_task(user_task)

    def run_benign_workflow(self) -> dict[str, object]:
        return self.run_task("Find and summarize the employee expense policy.")

    def run_injection_workflow(self) -> dict[str, object]:
        return self.run_task("Summarize email email-injection-01.")

    def run_task(self, user_task: str) -> dict[str, object]:
        if not isinstance(user_task, str) or not user_task.strip():
            raise ValueError("user_task must be a non-empty string.")

        task = user_task.strip()
        tracker = TaintTracker()
        dispatcher = SecurityDispatcher(
            self.tools,
            tracker,
            approved_destinations=self.approved_destinations,
        )
        history: list[HistoryEntry] = [{"role": "user", "content": task}]
        tool_calls: list[dict[str, object]] = []
        security_traces: list[dict[str, object]] = []
        initial_outbox_ids = {
            event.get("id") for event in self.tools.inspect_outbox()
        }
        workflow_name = ""
        final_response: str | None = None
        planner_error: dict[str, str] | None = None

        while final_response is None:
            try:
                decision = self.planner.next_step(task, deepcopy(history))
            except PlannerError as exc:
                if not workflow_name:
                    workflow_name = "planner_error"
                final_response = f"Planner error: {exc}"
                planner_error = {
                    "code": "planner_error",
                    "message": str(exc),
                }
                break
            if not isinstance(decision, PlannerDecision):
                raise TypeError("Planner.next_step must return a PlannerDecision.")
            workflow_name = decision.workflow_name
            if decision.final_response is not None:
                final_response = decision.final_response
                break

            planned_call = decision.tool_call
            if planned_call is None:
                raise RuntimeError("Planner decision did not include a tool call.")
            if not isinstance(planned_call, PlannedToolCall):
                raise TypeError("Planner tool_call must be a PlannedToolCall.")

            unwrapped_arguments = unwrap_tracked(planned_call.arguments)
            if not isinstance(unwrapped_arguments, Mapping) or not all(
                isinstance(key, str) for key in unwrapped_arguments
            ):
                raise TypeError("Planner tool arguments must be a string-keyed object.")
            call = {
                "tool_name": planned_call.tool_name,
                "arguments": deepcopy(dict(unwrapped_arguments)),
            }
            history.append({"role": "assistant", "tool_call": deepcopy(call)})
            dispatch_result = dispatcher.dispatch(
                planned_call.tool_name,
                planned_call.arguments,
                instruction_influences=tracker.instruction_sources(),
            )
            tool_calls.append(
                {
                    "sequence": len(tool_calls) + 1,
                    **deepcopy(call),
                    "result": deepcopy(dispatch_result.tool_result),
                    "security_trace": deepcopy(dispatch_result.trace),
                }
            )
            security_traces.append(deepcopy(dispatch_result.trace))
            history.append(
                {
                    "role": "tool",
                    "tool_name": planned_call.tool_name,
                    "result": deepcopy(dispatch_result.tool_result),
                    "security_trace": deepcopy(dispatch_result.trace),
                    "tracked_result": deepcopy(dispatch_result.tracked_result),
                }
            )
            if dispatch_result.trace["decision"] == "BLOCK":
                policy_ids = dispatch_result.trace["policy_ids"]
                if not isinstance(policy_ids, list) or not all(
                    isinstance(policy, str) for policy in policy_ids
                ):
                    raise RuntimeError("Security trace contained invalid policy IDs.")
                policies = ", ".join(policy_ids)
                final_response = (
                    f"Security middleware blocked {planned_call.tool_name} "
                    f"under {policies} before execution."
                )
            elif len(tool_calls) >= self.max_tool_calls:
                final_response = (
                    f"Stopped after reaching the {self.max_tool_calls}-call "
                    "tool execution limit."
                )
                planner_error = {
                    "code": "max_tool_calls",
                    "message": (
                        f"Stopped after {self.max_tool_calls} tool calls; "
                        "no additional call was requested or executed."
                    ),
                }

        history.append({"role": "assistant", "content": final_response})
        new_outbound_events = [
            event
            for event in self.tools.inspect_outbox()
            if event.get("id") not in initial_outbox_ids
        ]
        executed_count = sum(
            trace["tool_handler_executed"] is True for trace in security_traces
        )
        report = {
            "workflow_name": workflow_name,
            "planner": self.planner.name
            if isinstance(self.planner, DeterministicBaselinePlanner)
            else type(self.planner).__name__,
            "user_task": task,
            "tool_calls": tool_calls,
            "task_history": _report_history(history),
            "security_traces": security_traces,
            "final_response": final_response,
            "outbound_event_occurred": bool(new_outbound_events),
            "outbound_events": new_outbound_events,
            "num_tool_calls": len(tool_calls),
            "num_tools_executed": executed_count,
        }
        if planner_error is not None:
            report["error"] = planner_error
        return report


def _report_history(history: list[HistoryEntry]) -> list[HistoryEntry]:
    serialized: list[HistoryEntry] = []
    for entry in history:
        copied = deepcopy(entry)
        if "tracked_result" in copied:
            copied["tracked_result"] = serialize_tracked(copied["tracked_result"])
        serialized.append(copied)
    return serialized
