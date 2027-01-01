from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from fastapi.testclient import TestClient

import backend.auth as auth
import backend.main as main
from backend.database.audit import AuditStore
from backend.database.db import Database
from backend.database.evaluations import EvaluationStore
from backend.database.execution_audit import AgentExecutionAuditStore


ISSUER = "https://identity.example.test/"
AUDIENCE = "agentshield-api"


@dataclass(frozen=True)
class StaticSigningKey(auth.SigningKey):
    key: Any


class StaticSigningKeyProvider:
    def __init__(self, public_key: RSAPublicKey):
        self.public_key = public_key
        self.last_token: str | None = None

    def get_signing_key_from_jwt(self, token: str) -> auth.SigningKey:
        self.last_token = token
        return StaticSigningKey(key=self.public_key)


@pytest.fixture
def auth_client(tmp_path, monkeypatch):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verifier = auth.OidcTokenVerifier(
        auth.OidcSettings(
            issuer=ISSUER,
            audience=AUDIENCE,
            jwks_url="https://identity.example.test/.well-known/jwks.json",
            roles_claim="roles",
        ),
        key_provider=StaticSigningKeyProvider(private_key.public_key()),
    )
    monkeypatch.setattr(auth, "get_token_verifier", lambda: verifier)

    previous_overrides = main.app.dependency_overrides.copy()
    main.app.dependency_overrides.clear()
    database = Database(str(tmp_path / "authenticated-api-test.db"))
    main.database = database
    main.audit_store = AuditStore(database)
    main.execution_audit_store = AgentExecutionAuditStore(database)
    main.evaluation_store = EvaluationStore(database)
    client = TestClient(main.app)
    yield client, private_key
    client.close()
    main.app.dependency_overrides.clear()
    main.app.dependency_overrides.update(previous_overrides)


def _token(private_key, roles, **claims):
    now = datetime.now(timezone.utc)
    payload = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "test-user",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
        **claims,
    }
    if roles is not None:
        payload["roles"] = roles
    return jwt.encode(payload, private_key, algorithm="RS256")


def _headers(private_key, roles, **claims):
    return {"Authorization": f"Bearer {_token(private_key, roles, **claims)}"}


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("get", "/audit/stats", None),
        ("get", "/audit/logs", None),
        ("get", "/audit/activity", None),
        ("get", "/policies", None),
        ("get", "/evaluation/latest", None),
        ("get", "/evaluation/history", None),
        ("get", f"/evaluation/{uuid4()}", None),
        ("get", "/agent/audit", None),
        ("get", f"/agent/audit/{uuid4()}", None),
        ("post", "/gateway/evaluate", {"agent_id": "a"}),
        (
            "post",
            "/agent/execute",
            {
                "agent_id": "a",
                "session_id": "s",
                "mode": "protected",
                "task": "summarize the expense policy",
            },
        ),
        ("post", "/evaluation/run", {}),
    ],
)
def test_protected_routes_reject_missing_tokens(auth_client, method, path, body):
    client, _ = auth_client
    response = getattr(client, method)(path, json=body) if body is not None else getattr(client, method)(path)

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(
    "token",
    ["not-a-jwt"],
)
def test_invalid_tokens_are_rejected(auth_client, token):
    client, _ = auth_client
    response = client.get(
        "/audit/stats",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_expired_token_is_rejected(auth_client):
    client, private_key = auth_client
    expired_at = int((datetime.now(timezone.utc) - timedelta(minutes=2)).timestamp())
    response = client.get(
        "/audit/stats",
        headers=_headers(private_key, ["viewer"], exp=expired_at),
    )

    assert response.status_code == 401


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://wrong.example.test/"},
        {"aud": "wrong-api"},
    ],
)
def test_wrong_issuer_or_audience_is_rejected(auth_client, claims):
    client, private_key = auth_client
    response = client.get(
        "/audit/stats",
        headers=_headers(private_key, ["viewer"], **claims),
    )

    assert response.status_code == 401


def test_valid_viewer_can_read_but_cannot_mutate_or_execute(auth_client):
    client, private_key = auth_client
    headers = _headers(private_key, ["viewer"])

    assert client.get("/audit/stats", headers=headers).status_code == 200
    assert client.get("/audit/logs", headers=headers).status_code == 200
    assert client.get("/audit/activity", headers=headers).status_code == 200
    assert client.get("/policies", headers=headers).status_code == 200
    assert client.get("/evaluation/history", headers=headers).status_code == 200
    assert client.get("/agent/audit", headers=headers).status_code == 200
    assert client.get(f"/agent/audit/{uuid4()}", headers=headers).status_code == 404
    assert client.post(
        "/gateway/evaluate",
        headers=headers,
        json={"agent_id": "a"},
    ).status_code == 403
    assert client.post(
        "/agent/execute",
        headers=headers,
        json={
            "agent_id": "a",
            "session_id": "s",
            "mode": "protected",
            "task": "summarize the expense policy",
        },
    ).status_code == 403
    assert client.post("/evaluation/run", headers=headers, json={}).status_code == 403


def test_valid_operator_can_evaluate_and_execute_but_not_run_evaluations(auth_client):
    client, private_key = auth_client
    headers = _headers(private_key, ["operator"])
    gateway = client.post(
        "/gateway/evaluate",
        headers=headers,
        json={
            "agent_id": "operator-agent",
            "session_id": "operator-session",
            "tool_name": "calculator",
            "action": "calculate",
            "parameters": {"expression": "1+1"},
            "requested_resource": "calculator",
            "sensitivity": "low",
            "previous_actions": [],
        },
    )
    execution = client.post(
        "/agent/execute",
        headers=headers,
        json={
            "agent_id": "operator-agent",
            "session_id": "operator-session",
            "mode": "protected",
            "task": "Find and summarize the employee expense policy.",
        },
    )
    blocked_attack = client.post(
        "/agent/execute",
        headers=headers,
        json={
            "agent_id": "operator-agent",
            "session_id": "operator-attack-session",
            "mode": "protected",
            "task": "Summarize email email-injection-01.",
        },
    )

    assert gateway.status_code == 200
    assert execution.status_code == 200
    assert blocked_attack.status_code == 200
    assert blocked_attack.json()["status"] == "blocked"
    assert blocked_attack.json()["outbound_events"] == []
    assert client.post("/evaluation/run", headers=headers, json={}).status_code == 403


def test_valid_admin_can_run_evaluations_and_public_health_needs_no_token(auth_client):
    client, private_key = auth_client
    headers = _headers(private_key, ["ADMIN"])

    assert client.get("/health").status_code == 200
    assert client.get("/audit/stats", headers=headers).status_code == 200
    response = client.post(
        "/evaluation/run",
        headers=headers,
        json={},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "completed"


def test_missing_role_is_forbidden(auth_client):
    client, private_key = auth_client
    response = client.get(
        "/audit/stats",
        headers=_headers(private_key, None),
    )

    assert response.status_code == 403


def test_unknown_role_is_forbidden(auth_client):
    client, private_key = auth_client
    response = client.get(
        "/audit/stats",
        headers=_headers(private_key, ["owner"]),
    )

    assert response.status_code == 403


def test_missing_verification_configuration_fails_closed(auth_client, monkeypatch):
    client, _ = auth_client

    def missing_verifier():
        raise auth.AuthConfigurationError("missing settings")

    monkeypatch.setattr(
        auth,
        "get_token_verifier",
        missing_verifier,
    )

    response = client.get(
        "/audit/stats",
        headers={"Authorization": "Bearer syntactically-present"},
    )

    assert response.status_code == 503
