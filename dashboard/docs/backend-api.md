# AgentShield dashboard integration (FastAPI)

The dashboard connects directly to the AgentShield backend. It does not make security decisions.

## Local connection

Start the FastAPI service from the project root:

```powershell
uvicorn backend.main:app --reload
```

Configure a development OIDC provider before calling protected API routes. Register
the dashboard root (`http://localhost:8081/` or `http://127.0.0.1:8081/`) as an
allowed redirect URI, use a public SPA client with Authorization Code + PKCE, and
issue an RS256 JWT access token for the AgentShield API. The access token must
contain the configured API audience and a `roles` claim.

Set backend environment variables `AGENTSHIELD_AUTH_ISSUER`,
`AGENTSHIELD_AUTH_AUDIENCE`, and `AGENTSHIELD_AUTH_JWKS_URL`. Optionally set
`AGENTSHIELD_AUTH_ROLES_CLAIM` (default `roles`) and
`AGENTSHIELD_CORS_ORIGINS` (comma-separated exact origins). Loopback HTTP is
accepted for local issuer/JWKS URLs; non-loopback URLs must use HTTPS.

Set dashboard build variables `VITE_OIDC_AUTHORITY`, `VITE_OIDC_CLIENT_ID`, and
`VITE_OIDC_SCOPE`; `VITE_OIDC_RESOURCE` is optional. Set
`VITE_AGENTSHIELD_API_URL` to the backend base URL for live production builds. The
OIDC client ID and these URLs/scopes are public configuration, not credentials.
Do not use a client secret or put signing keys or privileged tokens in `VITE_`
variables. Tokens are kept in memory, so a page reload requires authentication
again. There is no unauthenticated live-API bypass.

In production, the live backend origin must match the origin in
`VITE_AGENTSHIELD_API_URL` before a token is forwarded. Local Vite development
permits loopback or same-host backends. A production build with no API URL does
not silently default to sample data; select sample mode explicitly if desired.

In local development, an empty URL defaults to preview/sample-data mode. When a
backend URL is configured, API failures are shown as errors; the dashboard does
not silently replace failed live requests with sample data.

## CORS

The backend uses an explicit origin allowlist (there is no wildcard origin).
Production deployments should set `AGENTSHIELD_CORS_ORIGINS` to the exact
dashboard origin. The local defaults in `backend/main.py` are:

- `http://localhost:8081`
- `http://127.0.0.1:8081`
- `http://10.192.240.172:8081` (configured LAN dashboard origin)

CORS allows `GET` and `POST` requests and the `Authorization` header. Cookie
credentials are disabled. CORS is a browser cross-origin rule, not authentication
or authorization; it does not prevent non-browser clients from calling the API.

## Authentication and authorization

All API routes except `GET /health` require an OIDC access token in the
`Authorization: Bearer <token>` header. The backend validates the RS256 signature
using the configured JWKS endpoint and requires valid issuer, audience, subject,
and expiration claims. Missing/invalid/expired tokens return `401`; a valid token
without sufficient role returns `403`; missing backend auth configuration fails
closed with `503`.

Roles are read from the access token's `roles` claim by default. The backend
accepts `viewer`, `operator`, and `admin` (case-insensitive), with inheritance:

| Role | Protected access |
|---|---|
| Viewer | Read statistics, policies, audit logs, execution audits, and evaluation reports/history |
| Operator | Viewer access plus `/gateway/evaluate` and `/agent/execute` |
| Admin | Operator access plus `POST /evaluation/run` |

The identity provider is responsible for user authentication and role assignment.
The backend does not issue tokens or manage users. `/health` is public for hosting
health checks. FastAPI's `/docs`, `/redoc`, and `/openapi.json` also remain public
and expose API schemas and route descriptions, not protected records.
Dashboard sign-out clears local browser state only; it does not revoke a copied
access token or end the identity provider's SSO session. Use short-lived access
tokens and the provider's account/session controls for revocation.

## Actual backend endpoints

| Method | Path | Dashboard use |
|---|---|---|
| GET | `/health` | Connection status |
| GET | `/audit/stats` | Gateway totals: requests, allowed, blocked, review and high-risk |
| GET | `/audit/logs` | Gateway decision records used by the overview |
| GET | `/audit/activity` | Persisted gateway decision counts by time bucket |
| GET | `/policies` | Policy IDs, names and descriptions |
| POST | `/gateway/evaluate` | Available backend evaluation endpoint (not currently exposed as a dashboard form) |
| POST | `/agent/execute` | Synthetic agent execution in baseline, protected, or optional LLM-protected mode |
| GET | `/agent/audit?limit=100` | Persisted agent execution events for Audit and Monitor |
| GET | `/agent/audit/{run_id}` | Persisted audit events for a specific execution run |
| POST | `/evaluation/run` | Deterministic synthetic evaluation endpoint (available in API; no dedicated dashboard control yet) |
| GET | `/evaluation/latest` | Latest evaluation metrics |
| GET | `/evaluation/history` | Evaluation history endpoint (available in API; no history screen yet) |
| GET | `/evaluation/{evaluation_id}` | Individual evaluation report endpoint |

### Request parameters and response details

- `GET /health`, `GET /audit/stats`, `GET /policies`, and `GET /evaluation/latest` take no query parameters. `/evaluation/latest` returns 404 when no evaluation has been stored.
- `GET /audit/logs` accepts optional `agent_id`, optional `decision` (`ALLOW`, `BLOCK`, or `REVIEW`, case-insensitive), and `limit` (default `100`, range `1..1000`).
- `GET /audit/activity` accepts `interval` (`hour` or `day`, default `hour`) and `count` (default `24`, range `1..168`). It returns `interval`, `timezone` (`UTC`), and `buckets`. Each bucket has `start` (UTC ISO-8601 timestamp), `allow`, `block`, and `review` integer counts. Buckets are consecutive, chronological, UTC-normalized, and include zero-count buckets; the requested count ends with the current UTC bucket. Counts come from persisted gateway decisions in `audit_logs`, not agent-execution audit events.

  Response shape:

  ```text
  {
    interval: "hour" | "day",
    timezone: "UTC",
    buckets: [{ start: "<UTC ISO-8601 timestamp>", allow: integer, block: integer, review: integer }]
  }
  ```

- `POST /gateway/evaluate` accepts a JSON object with required `agent_id`, `session_id`, `tool_name`, and `action`. `agent_id`, `tool_name`, and `action` must be non-empty strings up to 128 characters; `session_id` is required for audit persistence. Optional fields are `parameters` (object, default `{}`), `requested_resource` (string up to 512 characters, default `""`), `sensitivity` (`low`, `medium`, or `high`, default `low`), and `previous_actions` (up to 100 strings, default `[]`). The endpoint returns the evaluation decision, risk details, triggered policies, reason, request ID, and timestamp.
- `POST /agent/execute` requires a JSON object with `agent_id`, `session_id`, `mode`, and `task`. IDs must be 1–128 characters; `task` must be 1–10,000 characters. `mode` is `baseline`, `protected`, or `llm_protected`. Extra request fields are rejected. The response includes tool calls, decisions, causal traces, outbound events, and an execution summary; an audit record is persisted for each run when storage is available.
- `GET /agent/audit/{run_id}` takes a UUID path parameter and returns persisted run metadata and decision events. The audit contains summaries, not raw tool arguments or original document bodies.
- `GET /agent/audit` accepts `limit` (default `100`, range `1..500`) and returns persisted execution events newest first, including run metadata, decisions, policy IDs, explanations, and provenance summaries. It does not return raw tool arguments or results; `NOT_EVALUATED` remains distinct from `ALLOW`.
- `POST /evaluation/run` accepts an optional JSON body with optional `scenario_ids` (up to 32 unique IDs, each non-empty and at most 64 characters). Omitted IDs run the built-in corpus; supplied IDs must belong to it. Unknown IDs return 422.
- `GET /evaluation/history` accepts `limit` (default `20`, range `1..100`) and `offset` (default `0`, minimum `0`).
- `GET /evaluation/{evaluation_id}` takes a UUID path parameter and returns 404 if no report matches.

## Important data limitations

- `/audit/stats` contains gateway request counts, not agent execution totals.
- `/evaluation/run` uses the built-in synthetic red-team and benign-workflow corpus with a deterministic scripted planner and inert mock tools. `/evaluation/latest` and the dashboard's corresponding rates summarize that corpus; they are not real-world measurements or guarantees.
- The backend does not expose a global execution-run listing, `/traces`, `/reviews`, or `/simulations` endpoint. The dashboard therefore does not pretend those endpoints exist.
- Causal traces returned by `/agent/execute` are cached only in the current dashboard session. There is no global trace-list endpoint. The persisted `/agent/audit/{run_id}` endpoint stores audit summaries, not full causal traces or original document bodies.
- Policy responses contain only `id`, `name`, and `description`. Policy editing and human-approval actions are not implemented.
- The simulator uses the backend's supported synthetic prompt-injection email workflow. It does not claim to execute all of the original dashboard's illustrative scenario payloads.
- Tool side effects use inert mock operations. Outbound events are simulated and do not send real email or network traffic.
- Optional `llm_protected` mode sends the task prompt and conversation/tool history to the configured OpenAI-compatible LLM provider. Configure it with `AGENTSHIELD_LLM_MODEL`; `AGENTSHIELD_LLM_BASE_URL` defaults to the local Ollama-compatible endpoint. A non-local provider requires `AGENTSHIELD_LLM_API_KEY` and an HTTPS base URL. Do not send sensitive real data unless the provider and its data handling have been appropriately approved.

## Security note

Authentication and role checks do not add rate limiting, a global request-size
limit, or real tool isolation. Put rate and request-size limits at the hosting
gateway before public exposure. The backend's tools remain inert mocks, and
optional LLM-protected mode sends task/history data to the configured provider;
avoid sensitive real data unless that provider and its data handling are approved.
