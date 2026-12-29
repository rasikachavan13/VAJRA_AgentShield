import uuid
from datetime import datetime, timezone
from pydantic import BaseModel, Field, field_validator

from backend.security.risk_engine import RiskEngine


class EvaluationRequest(BaseModel):
    agent_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    action: str = Field(min_length=1, max_length=128)
    parameters: dict = Field(default_factory=dict)
    requested_resource: str = Field(default="", max_length=512)
    sensitivity: str = Field(default="low")
    previous_actions: list[str] = Field(default_factory=list, max_length=100)

    @field_validator("agent_id", "session_id", "tool_name", "action")
    @classmethod
    def strip_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("text fields must not be empty")
        return value

    @field_validator("sensitivity")
    @classmethod
    def normalize_sensitivity(cls, value: str) -> str:
        normalized = value.strip().lower()
        if normalized not in {"low", "medium", "high"}:
            raise ValueError("sensitivity must be low, medium, or high")
        return normalized

    @field_validator("previous_actions")
    @classmethod
    def normalize_actions(cls, values: list[str]) -> list[str]:
        return [value.strip().lower() for value in values if value.strip()]

    @field_validator("action")
    @classmethod
    def normalize_action(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("tool_name")
    @classmethod
    def normalize_tool(cls, value: str) -> str:
        return value.strip().lower()


def evaluate_request(payload: dict) -> dict:
    request = EvaluationRequest.model_validate(payload)
    result = RiskEngine().evaluate(request)
    return {
        "request_id": str(uuid.uuid4()),
        "agent_id": request.agent_id,
        "tool_name": request.tool_name,
        "decision": result["decision"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "triggered_policies": result["triggered_policies"],
        "reason": result["reason"],
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }
