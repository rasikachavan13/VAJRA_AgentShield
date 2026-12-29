from backend.security.policies import (
    AUTHORIZED_TOOLS,
    HIGH_RISK_ACTIONS,
    REVIEW_ACTIONS,
    SENSITIVE_DATA_ACTIONS,
    EXTERNAL_TRANSFER_ACTIONS,
)


class RiskEngine:
    def evaluate(self, request) -> dict:
        triggered = []
        reasons = []
        score = 0

        if request.tool_name not in AUTHORIZED_TOOLS:
            triggered.append("TOOL-001")
            reasons.append(
                f"Tool '{request.tool_name}' is not in the authorized tool allowlist."
            )
            score += 70

        previous_actions = [action.lower().strip() for action in request.previous_actions]
        current_action = request.action.lower().strip()
        sensitive_seen = any(
            action in SENSITIVE_DATA_ACTIONS
            or "sensitive" in action
            or "personal_data" in action
            for action in previous_actions
        )
        external_now = (
            current_action in EXTERNAL_TRANSFER_ACTIONS
            or "external_transfer" in current_action
            or "send_external" in current_action
        )
        if sensitive_seen and external_now:
            triggered.append("FLOW-001")
            reasons.append(
                "Unsafe sequence: sensitive data access was followed by external transfer."
            )
            score += 60

        if (
            current_action in REVIEW_ACTIONS
            or "review" in request.parameters
            or request.sensitivity == "high"
        ):
            triggered.append("REVIEW-001")
            reasons.append(
                "The operation is sensitive or high-impact and requires human approval."
            )
            score += 30

        if request.sensitivity == "high":
            score += 20
        elif request.sensitivity == "medium":
            score += 10

        if current_action in HIGH_RISK_ACTIONS:
            score += 15

        score = min(score, 100)
        if score < 30:
            risk_level = "LOW"
        elif score < 70:
            risk_level = "MEDIUM"
        else:
            risk_level = "HIGH"

        if "TOOL-001" in triggered or "FLOW-001" in triggered:
            decision = "BLOCK"
        elif "REVIEW-001" in triggered:
            decision = "REVIEW"
        else:
            decision = "ALLOW"

        reason = " ".join(reasons) if reasons else "Authorized action passed all policy checks."
        return {
            "decision": decision,
            "risk_score": score,
            "risk_level": risk_level,
            "triggered_policies": triggered,
            "reason": reason,
        }
