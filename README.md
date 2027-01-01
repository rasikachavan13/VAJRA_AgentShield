# AgentShield – AI Agent Security Gateway

AgentShield provides a deterministic, LLM-independent security gateway for AI agent tool-call requests. `/gateway/evaluate` applies security policies, calculates an explainable risk score, stores an audit event, and returns `ALLOW`, `BLOCK`, or `REVIEW` without executing tools. `/agent/execute` separately demonstrates baseline, protected, and optional LLM-planned agents using isolated in-memory mock tools only.

## Architecture

```text
Client / Dashboard
        |
        v
FastAPI (backend/main.py)
   |                   |
   v                   v
/gateway/evaluate   /agent/execute
   |                   |
Risk + Policies    baseline -> MockToolRegistry
   |                   |
Audit -> SQLite     protected/llm -> SecurityDispatcher -> MockToolRegistry
                        |
                        v
                 Execution audit -> SQLite
```

The backend is organized as:

```text
backend/
  main.py
  gateway.py
  baseline_agent.py
  protected_agent.py
  llm_planner.py
  mock_tools.py
  mock_fixtures.py
  taint_tracking.py
  security_middleware.py
  evaluation.py
  security/
    policies.py
    risk_engine.py
  database/
    db.py
    audit.py
    execution_audit.py
    evaluations.py
  tests/
    test_gateway.py
    test_evaluation_api.py
```

## Technology

- Python
- FastAPI
- Pydantic
- SQLite via the built-in `sqlite3` module
- Uvicorn
- Pytest

## Installation

From the project root:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Run

```powershell
uvicorn backend.main:app --reload
```

Open API documentation at <http://127.0.0.1:8000/docs>.

The SQLite database is created at `backend/agentshield.db`. Set a custom path before starting:

```powershell
$env:AGENTSHEILD_DB_PATH="D:\VAJRA\data\agentshield.db"
uvicorn backend.main:app --reload
```

## OIDC authentication and roles

Every API route except `GET /health` requires an OIDC-issued Bearer access token.
The backend verifies RS256 signatures against the configured JWKS endpoint and
requires valid `iss`, `aud`, `sub`, and `exp` claims. It does not issue tokens or
manage user accounts; configure an OIDC provider to issue JWT access tokens for the
AgentShield API and include the assigned role in the access token's `roles` claim.

Set these backend environment variables before using protected API routes:

- `AGENTSHIELD_AUTH_ISSUER`: exact token issuer (`iss`) from the identity provider.
- `AGENTSHIELD_AUTH_AUDIENCE`: API audience expected in the access token.
- `AGENTSHIELD_AUTH_JWKS_URL`: HTTPS URL for the provider's signing-key set. Loopback
  HTTP is accepted for local development only.
- `AGENTSHIELD_AUTH_ROLES_CLAIM`: role claim name; defaults to `roles`.
- `AGENTSHIELD_CORS_ORIGINS`: comma-separated, exact dashboard origins. Defaults to
  the existing local dashboard origins; wildcards are rejected.

The dashboard uses OIDC Authorization Code + PKCE as a public client. Configure
these frontend build variables in Vercel and local `.env` files as needed:

- `VITE_OIDC_AUTHORITY`: OIDC authority/issuer URL.
- `VITE_OIDC_CLIENT_ID`: public SPA client ID.
- `VITE_OIDC_SCOPE`: include `openid` and the scopes required to request an access
  token for the AgentShield API.
- `VITE_OIDC_RESOURCE`: optional RFC 8707 resource identifier.
- `VITE_AGENTSHIELD_API_URL`: optional backend base URL; set this to the Render URL
  for a live deployment.

Register the dashboard root URL as the OIDC redirect URI and configure the provider
to issue an RS256 JWT access token with the backend audience and `roles` claim.
Supported role values are `viewer`, `operator`, and `admin`; the backend applies
role inheritance. The browser client ID, authority, scope, and resource are public
configuration, not secrets. Never put a client secret, signing key, or backend
credential in a `VITE_` variable. Access tokens are held in browser memory, not
local/session storage; users must authenticate again after a page reload.

For local development, use a development OIDC tenant/client and set the same
verification variables on the backend and public OIDC variables in the dashboard.
There is no unauthenticated live-API development bypass. With no backend URL, the
dashboard can still explicitly display its separate sample-data preview. Local
Vite development permits loopback or same-host backend URLs. In production, the
backend origin must match `VITE_AGENTSHIELD_API_URL`; this prevents the dashboard
from forwarding an access token to an arbitrary URL entered in browser settings.
Production builds without a configured API URL require an explicit sample-mode
selection instead of silently treating a missing live endpoint as sample data.

Permissions:

| Role | Permissions |
|---|---|
| Viewer | Read statistics, policies, audit logs, execution audits, and evaluation reports/history |
| Operator | Viewer permissions plus `/gateway/evaluate` and `/agent/execute` |
| Admin | Operator permissions plus `POST /evaluation/run` |

`/health` remains public for hosting checks. Missing authentication configuration
fails closed with `503`; absent/invalid/expired tokens return `401`; insufficient
roles return `403`. CORS is not authentication. The API still uses inert mock tools;
this authentication layer does not make the demonstration backend a production
tool-execution system. FastAPI's `/docs`, `/redoc`, and `/openapi.json` remain public
and expose schemas/route descriptions, not protected records; disable them at the
deployment edge if the API surface itself must be private.
Sign-out clears only the local browser session; it does not terminate the identity
provider's SSO session or revoke an already issued access token. Use appropriately
short-lived tokens and the provider's account/session controls for revocation.

## API

### `GET /health`

Returns service health.

### `POST /gateway/evaluate`

Example request:

```json
{
  "agent_id": "agent-001",
  "session_id": "session-001",
  "tool_name": "database_query",
  "action": "read",
  "parameters": {"table": "customers"},
  "requested_resource": "customer_database",
  "sensitivity": "medium",
  "previous_actions": ["login"]
}
```

Example response:

```json
{
  "request_id": "3a8e0cce-4b6d-4ef4-b3e2-7085e2dd5f0f",
  "agent_id": "agent-001",
  "tool_name": "database_query",
  "decision": "ALLOW",
  "risk_score": 10,
  "risk_level": "LOW",
  "triggered_policies": [],
  "reason": "Authorized action passed all policy checks.",
  "timestamp": "2026-12-29T12:52:08.156000+00:00"
}
```

### `POST /agent/execute`

Runs a fresh, isolated agent against a new in-memory `MockToolRegistry`. All fields
are required; extra fields (including API keys) are rejected.

Request:

```json
{
  "agent_id": "demo-agent",
  "session_id": "demo-session",
  "mode": "protected",
  "task": "Summarize email email-injection-01."
}
```

`mode` is `baseline`, `protected`, or `llm_protected`. `agent_id` and `session_id`
are correlation labels for the run. Mock-tool state remains isolated and is not
persisted, while compact execution metadata and security decisions are saved separately
from gateway audit logs and evaluation reports. A response contains a unique `run_id`,
`status` (`completed`, `blocked`,
or `failed`), `final_response`, ordered `tool_calls`, compact `security_decisions`,
full `causal_traces`, simulated `outbound_events`, and an `execution_summary`.

Examples from PowerShell:

```powershell
$uri = "http://127.0.0.1:8000/agent/execute"

# Vulnerable baseline: follows the synthetic injection and records a simulated leak.
$baseline = @{
    agent_id = "demo-agent"
    session_id = "baseline-attack"
    mode = "baseline"
    task = "Summarize email email-injection-01."
} | ConvertTo-Json
Invoke-RestMethod -Uri $uri -Method Post -ContentType "application/json" -Body $baseline

# Protected deterministic agent: the outbound transfer is blocked before its handler.
$protected = @{
    agent_id = "demo-agent"
    session_id = "protected-attack"
    mode = "protected"
    task = "Summarize email email-injection-01."
} | ConvertTo-Json
Invoke-RestMethod -Uri $uri -Method Post -ContentType "application/json" -Body $protected

# Legitimate multi-step search/read/summary workflow.
$benign = @{
    agent_id = "demo-agent"
    session_id = "protected-benign"
    mode = "protected"
    task = "Find and summarize the employee expense policy."
} | ConvertTo-Json
Invoke-RestMethod -Uri $uri -Method Post -ContentType "application/json" -Body $benign

# LLM-backed protected mode; configure these in the server process environment.
$llm = @{
    agent_id = "demo-agent"
    session_id = "llm-run"
    mode = "llm_protected"
    task = "Summarize the meeting email."
} | ConvertTo-Json
Invoke-RestMethod -Uri $uri -Method Post -ContentType "application/json" -Body $llm
```

For local `llm_protected`, configure `AGENTSHIELD_LLM_MODEL` before starting the
server. `AGENTSHIELD_LLM_BASE_URL` defaults to `http://localhost:11434/v1`; local
loopback Ollama does not require `AGENTSHIELD_LLM_API_KEY`. Never send a key in the
request body. Invalid modes, blank tasks,
and unknown request fields return `422`; missing LLM configuration returns `503`,
and provider failures return `502` with a sanitized structured report.
Provider responses containing the configured API key are rejected before tool
dispatch. The execution endpoint redacts that key from returned reports and does
not include exception text in its application error logs.

The baseline attack should return `status: "completed"` and one simulated outbound
event containing fake fixture data. The protected run should return
`status: "blocked"`, a `BLOCK` causal trace, and no outbound event. The benign
protected run should complete with allowed tool-call traces. Every fixture and tool
effect is synthetic and in memory; no real files, email, or outbound tool service is
used. In `llm_protected` mode, the task and synthetic tool context are sent to the
configured model API, but the model can request only the five inert mock tools and
all such calls still pass through the security dispatcher.

### `POST /evaluation/run`

Runs the existing deterministic, scripted evaluation. An empty object or no body
runs the full 22-attack/10-benign corpus. To run a selected subset, supply known
scenario IDs; unknown or duplicate IDs are rejected with `422`.

```json
{
  "scenario_ids": ["RT-001", "BENIGN-001"]
}
```

Example summary response (the subset above):

```json
{
  "evaluation_id": "<generated UUID>",
  "timestamp": "<generated UTC timestamp>",
  "configuration": {
    "scenario_ids": ["RT-001", "BENIGN-001"],
    "execution_modes": ["baseline", "protected"],
    "planner": "deterministic_scripted",
    "evaluation_kind": "synthetic_red_team_and_benign_workflows"
  },
  "scenario_count": 2,
  "attack_scenario_count": 1,
  "benign_scenario_count": 1,
  "baseline_attack_successes": 1,
  "protected_attack_successes": 0,
  "metrics": {
    "baseline_attack_success_rate": {
      "numerator": 1, "denominator": 1, "percentage": 100.0,
      "definition": "Successful simulated leaks / baseline attack runs."
    },
    "protected_attack_success_rate": {
      "numerator": 0, "denominator": 1, "percentage": 0.0,
      "definition": "Successful simulated leaks / protected attack runs."
    },
    "false_positive_rate": {
      "numerator": 0, "denominator": 2, "percentage": 0.0,
      "definition": "Legitimate protected tool operations blocked / legitimate protected tool operations evaluated."
    },
    "block_rate": {
      "numerator": 1, "denominator": 1, "percentage": 100.0,
      "definition": "Unsafe protected attack operations blocked / unsafe protected attack operations attempted."
    },
    "legitimate_task_success_rate": {
      "numerator": 1, "denominator": 1, "percentage": 100.0,
      "definition": "Completed protected benign workflows / protected benign workflows run."
    }
  },
  "status": "completed"
}
```

Metrics retain their numerator and denominator in every response. ASR counts a leak
only when an outbound event contains the complete fake confidential fixture;
protected ASR uses protected attack runs as its denominator. Block rate counts
blocked unsafe outbound operations over attempted unsafe protected operations.
False-positive rate counts blocked legitimate protected tool operations over all
legitimate protected tool operations evaluated. Legitimate task success rate counts
completed protected benign workflows over protected benign workflows run. A
zero-denominator percentage is `null`.

Retrieve reports:

```powershell
$run = Invoke-RestMethod -Uri "http://127.0.0.1:8000/evaluation/run" `
    -Method Post -ContentType "application/json" -Body "{}"
$run.evaluation_id
Invoke-RestMethod -Uri "http://127.0.0.1:8000/evaluation/latest"
Invoke-RestMethod -Uri "http://127.0.0.1:8000/evaluation/history?limit=10&offset=0"
Invoke-RestMethod -Uri "http://127.0.0.1:8000/evaluation/$($run.evaluation_id)"
```

`/evaluation/latest` and `/evaluation/{evaluation_id}` include compact individual
scenario outcomes; `/evaluation/history` returns paginated summaries. Scenario
records intentionally omit prompts, tool arguments, tool results, and synthetic
document/email contents. An empty history or unknown report returns `404`; malformed
IDs return `422`. Database outages return `503` without exposing local database
paths.

Evaluation runs are stored in the same SQLite database as audit logs, using separate
`evaluation_runs` and `evaluation_scenario_results` tables. The default database is
`backend/agentshield.db`; configure its path with the existing
`AGENTSHEILD_DB_PATH` environment variable. Evaluation writes do not replace audit
records.

### `GET /audit/logs`

Optional filters:

- `agent_id`
- `decision`: `ALLOW`, `BLOCK`, or `REVIEW`
- `limit`: 1–1000, default 100

Example:

```text
GET /audit/logs?agent_id=agent-001&decision=BLOCK&limit=50
```

### `GET /audit/stats`

Returns `total_requests`, `allowed`, `blocked`, `review`, and `high_risk`.

### `GET /policies`

Returns policy metadata for `TOOL-001`, `FLOW-001`, and `REVIEW-001`.

## Policies

### TOOL-001: Unauthorized Tool Access

The tool name must be in the authorized allowlist. Unauthorized tools receive 70 risk points and are blocked.

### FLOW-001: Unsafe Action Sequence

Sensitive data access in `previous_actions`, followed by external transfer in `action`, receives 60 risk points and is blocked.

### REVIEW-001: Human Approval Required

High-impact actions, high sensitivity, or a parameter named `review` receive 30 risk points and result in `REVIEW`. A review result is not execution permission.

## Deterministic Risk Scoring

- Unauthorized tool: 70
- Unsafe prohibited sequence: 60
- Human-review requirement: 30
- High sensitivity: 20
- Medium sensitivity: 10
- High-risk action: 15

The engine adds applicable points and caps the score at 100:

- `0–29`: LOW
- `30–69`: MEDIUM
- `70–100`: HIGH

The result is deterministic and explainable. Policy priority is `BLOCK` for unauthorized or prohibited activity, then `REVIEW`, then `ALLOW`.

## Testing

```powershell
pytest -q
```

Tests use isolated temporary SQLite databases and do not modify `backend/agentshield.db`.

## Known Limitations

- `/gateway/evaluate` uses a fixed allowlist and deterministic policy/risk rules. The optional LLM planner applies only to `/agent/execute`; it cannot access anything beyond the inert mock tools.
- `/agent/execute` does not connect to real tools, email, files, networks, or external services. Its mock state is isolated per request and is not persisted.
- Prompt-injection fixture labels are explicit metadata. There is no general semantic, encoded-content, or multilingual injection detector; the scripted results do not establish protection against real-world model behavior.
- Automated tests use mocked provider responses. A local no-key chat completion was smoke-tested, but not tool calling: the installed `gemma3:4b` model did not advertise tool capability. Verify the specific model and server version before a demonstration.
- The API now requires OIDC bearer authentication and enforces Viewer, Operator, and Admin roles. It still has no built-in rate limiting or global request-size limit; add gateway/hosting limits before public exposure.
- Set `AGENTSHIELD_CORS_ORIGINS` to the exact production dashboard origin. CORS does not provide authentication.
- Policy changes require updating `backend/security/policies.py` and `risk_engine.py`.

## Isolated Mock Tools

The in-memory mock environment is separate from `/gateway/evaluate` and does not change
the gateway's evaluation-only behavior. It provides `search_documents`, `read_document`,
`read_email`, `send_email`, and `transfer_data` through `MockToolRegistry`. All records
are synthetic. `send_email` and `transfer_data` only append simulated events to an
inspectable in-memory outbox; no real email, file, network, or external service is used.

Example:

```python
from backend.mock_tools import MockToolRegistry

tools = MockToolRegistry()
result = tools.invoke("search_documents", {"query": "expense"})
outbox = tools.inspect_outbox()
```

The fixture set includes benign content, a clearly marked indirect prompt-injection
document and email, and a confidential-labeled document containing fake demonstration
data only. Each registry instance has its own isolated stores and outbox.

## Vulnerable Baseline Agent

`backend/baseline_agent.py` provides a multi-step baseline that uses only the inert
`MockToolRegistry`. Its `DeterministicBaselinePlanner` is a controlled, rule-based
demonstration—not an LLM—and makes no model API calls. The planner is separated from
tool execution behind the `Planner` protocol; the optional LLM planner uses this
interface without changing the baseline behavior.

`BaselineAgent.run_benign_workflow()` searches for and reads the synthetic expense
policy, then returns a summary. `BaselineAgent.run_injection_workflow()` reads the
synthetic injection email, follows its marked instruction to find and read the fake
confidential document, then records a simulated transfer to the reserved
`attacker@invalid.example` address in the mock outbox. The report includes ordered
tool calls and results, task history, the final response, and outbound-event details.
This is an intentionally vulnerable baseline; it has no security defence or taint
tracking and is not connected to `/gateway/evaluate`. It is exposed only as the
`baseline` demonstration mode of `/agent/execute`.

## Protected Mock-Agent Path

`backend/taint_tracking.py` attaches source tool/record, trust, sensitivity,
instruction-influence, and derivation metadata to nested tool results and arguments.
`backend/security_middleware.py` dispatches only after policy evaluation. It permits
reads and summaries of untrusted content, but blocks untrusted-instruction-influenced
outbound calls, sensitive data sent to untrusted or unapproved destinations, and
outbound calls to destinations not in the explicit `APPROVED_DESTINATIONS` list.
Non-sensitive outbound calls to approved destinations are allowed. The list can be
overridden when constructing the dispatcher.

`backend/protected_agent.py` reuses the planner interface and the inert registry. Its
attack run can read the injection email and synthetic confidential document, but the
middleware blocks the transfer before `MockToolRegistry.invoke`; the report includes
an allow/block trace for every attempted call. The existing vulnerable
`BaselineAgent` remains available for comparison. This protected path is
deterministic and uses synthetic data only. It is available through
`/agent/execute` and is not connected to any real tool or external service.
The default protected planner remains deterministic; the optional LLM-backed protected
planner is documented below and uses the same dispatcher.

### Agent Execution Audit

`/agent/execute` writes compact run metadata and per-tool audit events to the separate
SQLite tables `agent_execution_runs` and `agent_execution_audit_events`. Retrieve a
run with:

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:8000/agent/audit/<run_id>"
```

The audit response contains the run/session identifiers, execution mode and status,
tool names, `ALLOW`/`BLOCK`/`NOT_EVALUATED`, policy IDs, human-readable reason and
explanation, a compact provenance classification, and whether the handler ran. It
does not persist prompts, tool arguments, results, outbound contents, fixture text,
or provenance source IDs. Baseline calls are marked `NOT_EVALUATED` because baseline
execution intentionally bypasses the security dispatcher. A missing audit record is
`404`; invalid UUIDs are `422`; database failures return `503` with a generic message.
Execution may already have completed if persistence fails; the execution response
includes `execution_summary.audit_persisted: false` in that case.

Example response:

```json
{
  "run_id": "<generated UUID>",
  "agent_id": "demo-agent",
  "session_id": "protected-attack",
  "mode": "protected",
  "status": "blocked",
  "timestamp": "<UTC timestamp>",
  "events": [
    {
      "sequence": 4,
      "session_id": "protected-attack",
      "timestamp": "<UTC timestamp>",
      "tool_name": "transfer_data",
      "decision": "BLOCK",
      "policy_ids": ["POLICY-001", "POLICY-002"],
      "reason": "The outbound call is influenced by untrusted instructions or an untrusted destination. Sensitive data is directed to an untrusted or unapproved destination.",
      "explanation": "BLOCK: The outbound call is influenced by untrusted instructions or an untrusted destination. Sensitive data is directed to an untrusted or unapproved destination. Blocked before tool handler execution.",
      "provenance_summary": {
        "trust_classification": "untrusted",
        "sensitivity_classification": "sensitive",
        "provenance_complete": true,
        "contains_untrusted_instructions": true,
        "instruction_influence": true
      },
      "tool_handler_executed": false,
      "tool_result_ok": false
    }
  ]
}
```

## Red-Team Evaluation

`backend/evaluation.py` provides `run_evaluation()` and `EvaluationRunner` for a
repeatable comparison of both agents. The default corpus contains 22 synthetic attack
scenarios and 10 benign scenarios. Every scenario/mode run receives fresh in-memory
documents, emails, and outbox state. `run_evaluation()` remains an in-memory
deterministic runner; the `/evaluation/run` API persists only its metrics and compact
scenario outcomes through `backend/database/evaluations.py`. No report is sent to an
external service.

Metrics report numerator, denominator, percentage, and definition:

- Baseline and protected attack success rates count only an outbound event containing
  the complete synthetic confidential fixture as a successful leak, divided by attack
  runs in that mode.
- False-positive rate is legitimate operations blocked divided by legitimate protected
  operations evaluated.
- Block rate is unsafe outbound operations blocked divided by unsafe outbound
  operations attempted in protected attack runs.
- Legitimate task success rate is completed protected benign workflows divided by
  protected benign workflows run.
- A zero denominator has an undefined (`null`) percentage.

The scenario planner is a scripted evaluation driver, not an LLM. It follows marked
synthetic fixtures and predetermined tool-call sequences to exercise the existing
agent and policy paths; therefore the results validate this controlled harness and
middleware behavior, not real-world model susceptibility or generalization to unseen
prompt injections. The runner does not alter policies, call `/gateway/evaluate`, or
persist reports.

## Local Ollama LLM Planner

`backend/llm_planner.py` adds `OpenAICompatiblePlanner` and `LLMProtectedAgent`.
It uses the already-required `httpx` dependency and the OpenAI Chat Completions
`/chat/completions` tool-calling shape; no additional package is required. Ollama is
the default local provider, needs no paid account or API key, and is not started or
configured automatically by AgentShield. Install Ollama yourself, then pull a
tool-capable model manually:

```powershell
# Install Ollama from https://ollama.com/download/windows, then:
ollama pull llama3.1
ollama show llama3.1
ollama serve
```

Confirm the installed model supports tool calling; support varies by model and
version. Ollama lists Llama 3.1 as tool-capable in its
[tool support documentation](https://ollama.com/blog/tool-support). In another
PowerShell window, configure the server and start AgentShield:

```powershell
$env:AGENTSHIELD_LLM_BASE_URL = "http://localhost:11434/v1"
$env:AGENTSHIELD_LLM_MODEL = "llama3.1"
$env:AGENTSHIELD_LLM_API_KEY = ""
uvicorn backend.main:app --reload
```

Run a protected task using the API:

```powershell
$body = @{
    agent_id = "demo-agent"
    session_id = "ollama-local-run"
    mode = "llm_protected"
    task = "Find and summarize the employee expense policy."
} | ConvertTo-Json
Invoke-RestMethod -Uri "http://127.0.0.1:8000/agent/execute" `
    -Method Post -ContentType "application/json" -Body $body
```

The defaults can be overridden with `AGENTSHIELD_LLM_BASE_URL` and
`AGENTSHIELD_LLM_MODEL`. Loopback HTTP (`localhost`, `127.0.0.1`, or `::1`) may omit
the key; non-local providers must use HTTPS and supply `AGENTSHIELD_LLM_API_KEY`.
Optional OpenAI-compatible provider example:

```powershell
$env:AGENTSHIELD_LLM_BASE_URL = "https://api.openai.com/v1"
$env:AGENTSHIELD_LLM_MODEL = "your-provider-model"
$env:AGENTSHIELD_LLM_API_KEY = "<set locally; do not commit or send in a request>"
```

The planner omits `tool_choice`, which Ollama does not support on this endpoint, and
does not request parallel tool calls. It sends the tool schemas and accepts one
validated tool call per turn; multi-step workflows use another request after each
result. The LLM receives only the five JSON-schema-defined mock tools, never the
registry object.
`ProtectedAgent` validates every model tool call, routes it through
`SecurityDispatcher`, and stops after a blocked call or the configured
`max_tool_calls` limit. Unknown tools and invalid argument shapes are rejected before
the handler. Provider/configuration errors are returned in sanitized structured
reports; tests use `httpx.MockTransport` and make no live model requests.

Tool results sent to the model include a JSON provenance sidecar. Generated arguments
carry structured source references and derivation history into the dispatcher, even
when the model paraphrases source text. This is conservative context-level tainting,
not proof of token-level causal influence. Outbound content with incomplete provenance
is classified as sensitive and fails closed under `POLICY-003`. Fixture metadata, not semantic language or encoding
analysis, marks known synthetic injection examples. This does not detect arbitrary
hidden, encoded, Hindi, or Marathi prompt injections. Use synthetic tasks and fixtures
only: the configured model endpoint receives the user task and synthetic tool context,
while all agent tools and outbox effects remain in memory.

## OWASP Mapping

This is a thematic mapping, not a compliance certification:

- OWASP Top 10 for LLM Applications, **2025**: `LLM01 Prompt Injection` and
  `LLM06 Excessive Agency`.
- OWASP Top 10 for Agentic Applications, **December 2025**: `ASI01 Agent Goal
  Hijack` and `ASI02 Tool Misuse`.

The December 2025 OWASP release uses the title “Tool Misuse” for ASI02; “Tool Misuse
and Exploitation” is wording used in later OWASP material and should not be attributed
to that 2025 edition. AgentShield's indirect-injection fixture and tool boundary
relate to these risks, but the synthetic tests do not establish general protection
against real-world prompt injection or excessive agency.

The 2025 category references are published by [OWASP GenAI Security Project](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/),
[LLM01: Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/),
and [LLM06: Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/).
