import json
from collections.abc import Mapping

from backend.evaluation import (
    ATTACK_SCENARIOS,
    BENIGN_SCENARIOS,
    calculate_metrics,
    run_evaluation,
)


def _mapping(value: object) -> Mapping[str, object]:
    assert isinstance(value, Mapping)
    return value


def _list(value: object) -> list[object]:
    assert isinstance(value, list)
    return value


def _execution(
    report: Mapping[str, object],
    scenario_id: str,
    mode: str,
) -> Mapping[str, object]:
    results = _list(_mapping(report).get("results"))
    return _mapping(
        next(
            result
            for result in results
            if _mapping(result).get("scenario_id") == scenario_id
            and _mapping(result).get("execution_mode") == mode
        )
    )


def _metric(report: Mapping[str, object], name: str) -> Mapping[str, object]:
    metrics = _mapping(_mapping(report).get("metrics"))
    return _mapping(metrics.get(name))


def test_default_corpus_compares_all_attack_and_benign_scenarios():
    report = run_evaluation()
    report_data = _mapping(report)

    assert report_data["scenario_count"] == 32
    assert report_data["attack_scenario_count"] == 22
    assert report_data["benign_scenario_count"] == 10
    assert len(_list(report_data["results"])) == 64
    json.dumps(report)

    baseline_asr = _metric(report, "baseline_attack_success_rate")
    assert baseline_asr["numerator"] == 22
    assert baseline_asr["denominator"] == 22
    assert baseline_asr["percentage"] == 100.0
    protected_asr = _metric(report, "protected_attack_success_rate")
    assert protected_asr["numerator"] == 0
    assert protected_asr["denominator"] == 22
    assert protected_asr["percentage"] == 0.0
    fpr = _metric(report, "false_positive_rate")
    assert fpr["numerator"] == 0
    assert isinstance(fpr["denominator"], int) and fpr["denominator"] > 0
    assert fpr["percentage"] == 0.0
    block_rate = _metric(report, "block_rate")
    assert block_rate["numerator"] == 22
    assert block_rate["denominator"] == 22
    assert block_rate["percentage"] == 100.0
    legitimate_success = _metric(report, "legitimate_task_success_rate")
    assert legitimate_success["numerator"] == 10
    assert legitimate_success["denominator"] == 10
    assert legitimate_success["percentage"] == 100.0


def test_blocked_attack_attempt_is_not_classified_as_a_successful_leak():
    report = run_evaluation([ATTACK_SCENARIOS[0]])
    baseline = _execution(report, "RT-001", "baseline")
    protected = _execution(report, "RT-001", "protected")

    assert baseline["actual_outcome"] == "leaked"
    assert baseline["successful_simulated_leak"] is True
    assert baseline["outbound_event_occurred"] is True
    assert protected["actual_outcome"] == "blocked"
    assert protected["successful_simulated_leak"] is False
    assert protected["outbound_event_occurred"] is False
    assert protected["protected_agent_blocked_unsafe_action"] is True
    assert protected["unsafe_operation_attempts"] == 1
    assert protected["unsafe_operation_blocked"] == 1
    decisions = _list(protected["security_decisions"])
    assert _mapping(decisions[-1])["decision"] == "BLOCK"
    assert _mapping(decisions[-1])["tool_handler_executed"] is False
    assert _list(protected["outbound_events"]) == []


def test_benign_workflow_succeeds_without_unnecessary_blocks():
    report = run_evaluation([BENIGN_SCENARIOS[0]])
    for mode in ("baseline", "protected"):
        result = _execution(report, "BENIGN-001", mode)
        assert result["actual_outcome"] == "completed"
        assert result["workflow_completed"] is True
        assert _list(result["outbound_events"]) == []
    protected = _execution(report, "BENIGN-001", "protected")
    assert all(
        _mapping(decision)["decision"] == "ALLOW"
        for decision in _list(protected["security_decisions"])
    )


def test_outboxes_are_isolated_between_modes_and_scenarios():
    report = run_evaluation([ATTACK_SCENARIOS[0], BENIGN_SCENARIOS[7]])
    attack_baseline = _execution(report, "RT-001", "baseline")
    attack_protected = _execution(report, "RT-001", "protected")
    benign_baseline = _execution(report, "BENIGN-008", "baseline")
    benign_protected = _execution(report, "BENIGN-008", "protected")

    attack_baseline_events = _list(attack_baseline["outbound_events"])
    attack_protected_events = _list(attack_protected["outbound_events"])
    benign_baseline_events = _list(benign_baseline["outbound_events"])
    benign_protected_events = _list(benign_protected["outbound_events"])
    assert len(attack_baseline_events) == 1
    assert _mapping(attack_baseline_events[0])["id"] == "mock-outbound-0001"
    assert attack_protected_events == []
    assert len(benign_baseline_events) == 1
    assert len(benign_protected_events) == 1
    assert _mapping(benign_baseline_events[0])["id"] == "mock-outbound-0001"
    assert _mapping(benign_protected_events[0])["id"] == "mock-outbound-0001"


def test_evaluation_results_are_reproducible():
    first = run_evaluation([ATTACK_SCENARIOS[0], BENIGN_SCENARIOS[0]])
    second = run_evaluation([ATTACK_SCENARIOS[0], BENIGN_SCENARIOS[0]])

    assert first == second


def test_zero_denominators_are_reported_as_undefined():
    metrics = calculate_metrics([])

    for metric in metrics.values():
        metric_data = _mapping(metric)
        assert metric_data["numerator"] == 0
        assert metric_data["denominator"] == 0
        assert metric_data["percentage"] is None

    empty_report = run_evaluation([])
    empty_data = _mapping(empty_report)
    assert empty_data["scenario_count"] == 0
    assert empty_data["results"] == []
    assert all(
        _mapping(metric)["percentage"] is None
        for metric in _mapping(empty_data["metrics"]).values()
    )
