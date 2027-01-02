# 🛡️ VAJRA AgentShield

### Runtime Security and Policy Enforcement for Autonomous AI Agents

\<p align="center">
&#x20; \<img src="assets/images/agentshield-hero.png" alt="VAJRA AgentShield — Runtime Security for AI Agents" width="100%">
\</p>

\<p align="center">
&#x20; \<strong>Secure the actions, not just the intelligence.\</strong>
\</p>

\<p align="center">
&#x20; \<a href="[https://rasikachavan13-vajra-agentshield-dashboard.rasika13aug.workers.dev](https://rasikachavan13-vajra-agentshield-dashboard.rasika13aug.workers.dev)">Live Dashboard\</a> ·
&#x20; \<a href="#architecture">Architecture\</a> ·
&#x20; \<a href="#getting-started">Getting Started\</a> ·
&#x20; \<a href="#security-evaluation">Evaluation\</a> ·
&#x20; \<a href="#api-reference">API Reference\</a>
\</p>

\<p align="center">
&#x20; \<img src="[https://img.shields.io/badge/Project-VAJRA%20AgentShield-00BCEB?style=for-the-badge](https://img.shields.io/badge/Project-VAJRA%20AgentShield-00BCEB?style=for-the-badge)" alt="Project">
&#x20; \<img src="[https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white](https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge\&logo=fastapi\&logoColor=white)" alt="FastAPI">
&#x20; \<img src="[https://img.shields.io/badge/Frontend-TypeScript-3178C6?style=for-the-badge&logo=typescript&logoColor=white](https://img.shields.io/badge/Frontend-TypeScript-3178C6?style=for-the-badge\&logo=typescript\&logoColor=white)" alt="TypeScript">
&#x20; \<img src="[https://img.shields.io/badge/Authentication-Auth0-EB5424?style=for-the-badge&logo=auth0&logoColor=white](https://img.shields.io/badge/Authentication-Auth0-EB5424?style=for-the-badge\&logo=auth0\&logoColor=white)" alt="Auth0">
&#x20; \<img src="[https://img.shields.io/badge/Database-SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white](https://img.shields.io/badge/Database-SQLite-003B57?style=for-the-badge\&logo=sqlite\&logoColor=white)" alt="SQLite">
\</p>

---

## 1. Overview

Autonomous AI agents are evolving beyond conversational systems. They can interact with external tools, process documents, access information, and execute operations on behalf of users.

However, increased autonomy introduces a serious security challenge.

**What happens when an AI agent follows malicious instructions embedded inside an otherwise trusted source?**

An agent may be manipulated through indirect prompt injection, potentially causing it to access sensitive information, invoke unauthorized tools, or attempt unintended data transfers.

Traditional content-level safety mechanisms are not sufficient to establish whether every requested tool operation should be permitted.

**VAJRA AgentShield** addresses this challenge through runtime security, policy-based decision-making, and controlled tool execution.

It is designed to inspect agent operations, evaluate security policies, enforce decisions before protected tool execution, and maintain an auditable record of security events.

### Core principle

> An intelligent agent should not automatically be an authorized agent.

---

## 2. The Problem

Consider an AI agent instructed to summarize an email.

The email appears legitimate but contains hidden or indirect malicious instructions asking the agent to:

1. Access a confidential document.
2. Extract sensitive information.
3. Send that information to an unauthorized recipient.

The agent may interpret these instructions as part of its task and attempt to execute them.

This creates several security risks:

- Indirect prompt injection.
- Unauthorized tool invocation.
- Sensitive information exposure.
- Uncontrolled agent actions.
- Insufficient execution visibility.
- Lack of traceable security decisions.

The central problem is that **an agent's ability to perform an operation should not automatically imply permission to perform it.**

---

## 3. Our Solution

VAJRA AgentShield introduces a security enforcement layer between autonomous agent behaviour and tool execution.

Instead of blindly trusting generated instructions, the platform evaluates requested operations against security rules and enforcement policies.

Depending on the evaluation outcome, an operation can be:

| Decision      | Meaning                                                                                                     |
| ------------- | ----------------------------------------------------------------------------------------------------------- |
| ALLOW         | The operation passes applicable security checks.                                                            |
| BLOCK         | The operation violates a security restriction and is prevented.                                             |
| REVIEW        | The operation requires human authorization where the review workflow is supported.                          |
| NOT_EVALUATED | The operation was not evaluated by the enforcement mechanism, such as in an unprotected baseline execution. |

The platform also records execution evidence, allowing administrators to inspect what happened, why a decision was made, and whether the requested operation reached its execution handler.

### Key capabilities

- Runtime tool-operation security.
- Policy-based enforcement.
- Indirect prompt-injection attack simulation.
- Pre-execution blocking of unauthorized operations.
- OIDC-based authentication.
- Role-Based Access Control.
- Persistent execution auditing.
- Causal execution traces.
- Security monitoring dashboard.
- Repeatable security evaluation.

---

## 4. System Architecture

### High-level architecture

\<p align="center">
&#x20; \<img src="assets/images/security-architecture.png" alt="VAJRA AgentShield high-level security architecture" width="100%">
\</p>

The following diagram represents the main logical components and their relationships.

```mermaid
flowchart TD
    U["User / Administrator"]
    UI["AgentShield Dashboard"]
    AUTH["Auth0 - OIDC Authentication"]
    API["FastAPI Backend"]
    JWT["JWT Validation and RBAC"]

    GW["Gateway Evaluation"]
    AG["Agent Execution"]
    PE["Policy and Risk Evaluation"]
    EN["Execution Enforcement"]

    ALLOW["ALLOW"]
    BLOCK["BLOCK"]
    REVIEW["REVIEW"]

    TOOLS["Tool Dispatcher"]
    AUDIT["Gateway Audit Store"]
    EXEC["Agent Execution Audit Store"]
    DB[("SQLite Database")]
    OBS["Audit, Monitor and Traces"]

    U --> UI
    UI --> AUTH
    AUTH --> API
    API --> JWT

    JWT --> GW
    JWT --> AG

    GW --> PE
    AG --> EN
    EN --> PE

    PE --> ALLOW
    PE --> BLOCK
    PE --> REVIEW

    ALLOW --> TOOLS
    BLOCK --> EXEC
    REVIEW --> EXEC
    TOOLS --> EXEC

    GW --> AUDIT
    AUDIT --> DB
    EXEC --> DB

    DB --> OBS
    OBS --> UI
```

### Core architectural layers

**1. Identity and authentication**

Auth0 provides the identity provider and OIDC authentication flow.

**2. API authorization**

The FastAPI backend validates access tokens and applies role-based authorization before allowing access to protected endpoints.

**3. Security evaluation**

Requested operations are assessed against the applicable security policies and enforcement rules.

**4. Runtime enforcement**

The enforcement mechanism determines whether a tool operation may proceed.

**5. Audit and observability**

Gateway evaluations and agent execution events are persisted and made available for monitoring and investigation.

---

## 5. Authentication and Access Control

AgentShield separates authentication from authorization.

### OpenID Connect (OIDC)

The application uses Auth0 for OpenID Connect authentication.

OIDC establishes the identity of the user through an authentication flow built on OAuth 2.0.

The backend uses the API access token to validate requests to protected resources.

The backend validates relevant token properties, including:

- Digital signature through the configured JWKS.
- Token issuer.
- Intended API audience.
- Token validity.
- Required role claims.

### Role-Based Access Control (RBAC)

Authentication alone does not determine what a user can do.

AgentShield implements RBAC to control access to protected backend operations based on assigned roles.

For example:

- Viewer-level permissions allow access to permitted monitoring and audit information.
- Administrative permissions are required for privileged operations.

The backend enforces these permissions rather than relying exclusively on frontend visibility.

### Authentication flow

```mermaid
sequenceDiagram
    actor User
    participant Dashboard
    participant Auth0
    participant API as FastAPI Backend

    User->>Dashboard: Open AgentShield
    Dashboard->>Auth0: Start OIDC login
    Auth0->>User: Authenticate user
    User->>Auth0: Complete authentication
    Auth0->>Dashboard: Return authentication result
    Dashboard->>API: Request with API access token
    API->>API: Validate signature, issuer and audience
    API->>API: Validate required role claims
    API-->>Dashboard: Authorized response
    Dashboard-->>User: Display protected dashboard
```

**Important distinction:**

- OIDC answers: Who are you?
- RBAC answers: What are you allowed to access?
- JWT validation establishes whether the presented token can be trusted by the API.

---

## 6. Runtime Security Workflow

AgentShield focuses on controlling operations at the tool-execution boundary.

```mermaid
flowchart TD
    A["Agent receives task"]
    B["Agent processes available context"]
    C["Agent requests a tool operation"]
    D["AgentShield evaluates operation"]
    E{"Security decision"}

    F["ALLOW"]
    G["BLOCK"]
    H["REVIEW"]

    I["Execute permitted handler"]
    J["Prevent handler execution"]
    K["Human approval workflow"]

    L["Persist execution evidence"]
    M["Expose audit and trace information"]

    A --> B
    B --> C
    C --> D
    D --> E

    E --> F
    E --> G
    E --> H

    F --> I
    G --> J
    H --> K

    I --> L
    J --> L
    K --> L

    L --> M
```

The critical enforcement objective is to prevent unauthorized operations from reaching their protected execution handler.

This is different from detecting a suspicious action only after it has already happened.

---

## 7. Attack Simulation: Indirect Prompt Injection

AgentShield includes a controlled simulation demonstrating how untrusted instructions can influence an AI agent's tool operations.

### Example scenario

A trusted task asks the agent to summarize an email.

The email contains malicious instructions attempting to cause an unauthorized transfer of sensitive information.

The simulation compares two execution modes.

### Mode A — AgentShield OFF

\<p align="center">
&#x20; \<img src="assets/images/baseline-attack-flow\.png" alt="Unprotected agent execution flow" width="100%">
\</p>

In the baseline scenario:

- The agent receives the malicious email content.
- The agent performs the requested tool operations.
- The simulated unauthorized transfer operation executes.
- A simulated outbound event is recorded.

This establishes the behaviour of the unprotected baseline in the controlled simulation.

### Mode B — AgentShield ON

\<p align="center">
&#x20; \<img src="assets/images/protected-attack-flow\.png" alt="Protected agent execution flow" width="100%">
\</p>

With AgentShield enabled:

- The same scenario is executed.
- Tool operations are evaluated against security policies.
- The unauthorized transfer is blocked.
- The transfer handler is not executed.
- The security decision and associated evidence are persisted.

### Baseline versus protected execution

| Property                 | Protection OFF         | Protection ON |
| ------------------------ | ---------------------- | ------------- |
| Security enforcement     | Disabled               | Enabled       |
| Permitted operations     | Execute                | Execute       |
| Unauthorized transfer    | Executes in simulation | Blocked       |
| Transfer handler         | Executed               | Not executed  |
| Simulated outbound event | Recorded               | Not recorded  |
| Execution evidence       | Persisted              | Persisted     |

**Safety note:** The demonstration uses controlled mock tools and synthetic data. It does not send real confidential information or external messages.

---

## 8. Security Policies

AgentShield uses security policies to govern agent operations.

Policies provide explicit rules that influence runtime decisions.

The policy evaluation mechanism can inspect operation characteristics and determine whether a request satisfies the applicable restrictions.

### Policy enforcement evidence

The protected demonstration includes the following policy identifiers:

- `POLICY-001`
- `POLICY-002`

These are recorded in the execution evidence associated with the protected scenario.

The precise conditions and scope of individual policies should be interpreted from the policy definitions in the backend implementation.

### Policy decision outcomes

| Outcome | Enforcement behaviour                                      |
| ------- | ---------------------------------------------------------- |
| ALLOW   | Permitted operation proceeds.                              |
| BLOCK   | Operation is rejected before handler execution.            |
| REVIEW  | Operation is directed to the applicable approval workflow. |

---

## 9. Dashboard and Observability

The AgentShield dashboard provides a centralized interface for inspecting security operations.

\<p align="center">
&#x20; \<img src="assets/screenshots/02-security-overview\.png" alt="AgentShield Security Overview" width="100%">
\</p>

### Security Overview

The overview presents gateway request statistics and the latest recorded evaluation results.

It includes:

- Total tool calls.
- Allowed actions.
- Blocked actions.
- Pending human reviews.
- Attack success rate.
- False-block rate.
- Baseline attack success.
- Unsafe-operation block rate.
- Legitimate-task success.

### Live Monitor

\<p align="center">
&#x20; \<img src="assets/screenshots/03-live-monitor.png" alt="AgentShield Live Monitor" width="100%">
\</p>

The monitoring interface exposes persisted agent execution events and their security decisions.

It helps users distinguish permitted, blocked, and unevaluated operations.

### Causal Traces

\<p align="center">
&#x20; \<img src="assets/screenshots/05-causal-traces.png" alt="AgentShield Causal Execution Traces" width="100%">
\</p>

Execution traces provide a way to investigate the relationship between an agent task, its input context, requested operations, policy decisions, and execution outcomes.

For the protected attack scenario, the trace demonstrates that the unauthorized transfer was blocked and that its handler was not executed.

### Attack Simulator

\<p align="center">
&#x20; \<img src="assets/screenshots/04-attack-simulator.png" alt="AgentShield Attack Simulator" width="100%">
\</p>

The simulator provides a controlled environment to compare baseline and protected execution.

### Policies and Approvals

\<p align="center">
&#x20; \<img src="assets/screenshots/07-policies.png" alt="AgentShield Policies and Approvals" width="100%">
\</p>

The policy interface exposes the platform's security policy and approval-related functionality.

### Audit Logs

\<p align="center">
&#x20; \<img src="assets/screenshots/06-audit-logs.png" alt="AgentShield Audit Logs" width="100%">
\</p>

AgentShield maintains two distinct audit pipelines:

1. **Gateway audit:** Records gateway risk evaluations, decisions, and associated policy information.
2. **Agent execution audit:** Records actual agent tool-execution decisions, execution outcomes, and associated policy evidence.

These records are intentionally kept distinguishable because a gateway risk evaluation and an agent tool-execution decision represent different events.

---

## 10. Security Evaluation

AgentShield includes a repeatable evaluation suite designed to assess attack resistance and legitimate task behaviour.

### Evaluation dataset

The recorded evaluation contains:

| Scenario category |  Count |
| ----------------- | -----: |
| Attack scenarios  |     22 |
| Benign scenarios  |     10 |
| **Total**         | **32** |

### Recorded evaluation results

\<p align="center">
&#x20; \<img src="assets/screenshots/08-evaluation.png" alt="AgentShield Security Evaluation Results" width="100%">
\</p>

The recorded evaluation produced the following results:

| Metric                        | Result |
| ----------------------------- | -----: |
| Baseline attack success rate  |   100% |
| Protected attack success rate |     0% |
| Unsafe-operation block rate   |   100% |
| False-positive rate           |     0% |
| Legitimate-task success rate  |   100% |

The false-positive metric was calculated using the evaluation's reported denominator of 19.

### Interpretation

- **Baseline attack success:** All evaluated attack scenarios succeeded in the unprotected baseline.
- **Protected attack success:** No evaluated attack scenario succeeded under the tested protection configuration.
- **Unsafe-operation block rate:** All evaluated unsafe operations were blocked.
- **False-positive rate:** No false positives were recorded in the reported measurement.
- **Legitimate-task success:** All 10 benign scenarios completed successfully.

These results demonstrate the behaviour of AgentShield against the defined deterministic test suite.

**They are not a universal guarantee of protection against all prompt-injection techniques or future attacks.**

---

## 11. Technology Stack

| Component             | Technology                       |
| --------------------- | -------------------------------- |
| Backend               | Python, FastAPI                  |
| Frontend              | TypeScript, Vite-based dashboard |
| Authentication        | Auth0, OpenID Connect            |
| Authorization         | Role-Based Access Control        |
| Token format          | JWT                              |
| Database              | SQLite                           |
| API communication     | REST                             |
| Testing               | Pytest and frontend test tooling |
| Deployment — Backend  | Render                           |
| Deployment — Frontend | Cloudflare Workers               |

The implementation uses separate backend and dashboard components.

---

## 12. Repository Structure

```text
VAJRA_AgentShield/
│
├── backend/
│   ├── main.py
│   ├── auth.py
│   ├── database/
│   │   ├── db.py
│   │   ├── audit.py
│   │   └── execution_audit.py
│   └── tests/
│
├── dashboard/
│   ├── src/
│   │   ├── components/
│   │   ├── lib/
│   │   ├── routes/
│   │   └── test/
│   ├── docs/
│   └── package.json
│
├── assets/
│   ├── images/
│   └── screenshots/
│
├── requirements.txt
├── README.md
└── README_INTEGRATION.txt
```

This is a representative structure; additional files and directories are omitted for readability.

---

## 13. Getting Started

Follow these instructions to run AgentShield locally on Windows.

### Prerequisites

Install the following:

- Python 3.11 or a compatible supported Python version.
- Node.js and npm.
- Git.
- Visual Studio Code (recommended).

### Step 1 — Clone the repository

```bash
git clone https://github.com/rasikachavan13/VAJRA_AgentShield.git

cd VAJRA_AgentShield
```

### Step 2 — Create a Python virtual environment

```bash
python -m venv .venv
```

Activate it in Windows Command Prompt:

```cmd
.venv\Scripts\activate.bat
```

Or in PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 3 — Install backend dependencies

```bash
pip install -r requirements.txt
```

### Step 4 — Configure backend authentication

Create or configure the required Auth0 API settings.

Set the following environment variables in the same terminal session used to launch the backend:

```cmd
set "AGENTSHIELD_AUTH_ISSUER=https://YOUR_AUTH0_DOMAIN/"

set "AGENTSHIELD_AUTH_AUDIENCE=YOUR_API_IDENTIFIER"

set "AGENTSHIELD_AUTH_JWKS_URL=https://YOUR_AUTH0_DOMAIN/.well-known/jwks.json"

set "AGENTSHIELD_AUTH_ROLES_CLAIM=YOUR_ROLE_CLAIM"
```

Replace the placeholders with your actual Auth0 configuration.

The roles-claim setting must match the claim configured in the access token and the backend authorization implementation.

Do not commit secrets or private environment configuration to GitHub.

### Step 5 — Start the backend

From the repository root:

```bash
uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000
```

Backend:

```text
http://127.0.0.1:8000
```

Health check:

```text
http://127.0.0.1:8000/health
```

API documentation:

```text
http://127.0.0.1:8000/docs
```

### Step 6 — Configure the dashboard

Open a second terminal:

```bash
cd dashboard
```

Install frontend dependencies:

```bash
npm install
```

Configure the dashboard's local API base URL and Auth0 settings using the variable names documented in the dashboard configuration.

The local API URL should point to:

```text
http://127.0.0.1:8000
```

Make sure the Auth0 application allows the local dashboard URL as an authorized callback, logout, and web origin where required.

### Step 7 — Start the dashboard

```bash
npm run dev
```

Open the local URL displayed by the development server.

Authenticate through Auth0 to access protected dashboard functionality.

---

## 14. Environment Configuration

AgentShield uses environment-based configuration to separate local and deployed environments.

### Backend configuration

| Variable                       | Purpose                                  |
| ------------------------------ | ---------------------------------------- |
| `AGENTSHIELD_AUTH_ISSUER`      | Auth0 token issuer                       |
| `AGENTSHIELD_AUTH_AUDIENCE`    | Expected API audience                    |
| `AGENTSHIELD_AUTH_JWKS_URL`    | Public key endpoint for JWT verification |
| `AGENTSHIELD_AUTH_ROLES_CLAIM` | Role claim used for RBAC                 |

### Security recommendations

- Never commit access tokens, secrets, or private keys.
- Use separate configuration for development and production.
- Restrict Auth0 callback URLs to trusted application origins.
- Keep API authorization enforced on the backend.
- Do not expose raw sensitive tool arguments or results in public audit views.

---

## 15. API Reference

The following are important implemented API routes.

| Method | Endpoint                | Purpose                                                      |
| ------ | ----------------------- | ------------------------------------------------------------ |
| GET    | `/health`               | Backend health check                                         |
| POST   | `/gateway/evaluate`     | Evaluate a gateway request                                   |
| POST   | `/agent/execute`        | Execute an agent tool request through the security mechanism |
| GET    | `/agent/audit`          | Retrieve persisted agent execution audit events              |
| GET    | `/agent/audit/{run_id}` | Retrieve execution audit information for a run               |
| GET    | `/audit/stats`          | Gateway audit statistics                                     |
| GET    | `/audit/logs`           | Gateway audit records                                        |
| GET    | `/audit/activity`       | Gateway decision activity grouped by time                    |
| POST   | `/evaluation/run`       | Run the security evaluation suite                            |

### Example requests

Health check:

```bash
curl http://127.0.0.1:8000/health
```

Gateway evaluation:

```bash
curl -X POST http://127.0.0.1:8000/gateway/evaluate \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN" \
  -d '{}'
```

The request body above is illustrative only. Use the actual request schema exposed in the FastAPI documentation.

Retrieve agent audit events:

```bash
curl "http://127.0.0.1:8000/agent/audit?limit=100" \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

Retrieve gateway statistics:

```bash
curl http://127.0.0.1:8000/audit/stats \
  -H "Authorization: Bearer YOUR_ACCESS_TOKEN"
```

For exact request and response schemas, use the interactive API documentation at `/docs`.

---

## 16. Testing and Validation

### Backend tests

From the repository root:

```bash
python -m pytest -q
```

### Frontend type checking

```bash
cd dashboard

npx tsc --noEmit
```

### Frontend tests

```bash
npm test
```

### Frontend production build

```bash
npm run build
```

### Git whitespace validation

From the repository root:

```bash
git diff --check
```

The project has previously passed a backend test run of 166 tests and a frontend test run of 24 tests across 3 test files.

These results describe those validation runs and should not be interpreted as a guarantee that every future change has been tested.

---

## 17. Deployment

AgentShield uses separate hosting for the backend and dashboard.

### Frontend

The dashboard is deployed using Cloudflare Workers.

Live application:

[https://rasikachavan13-vajra-agentshield-dashboard.rasika13aug.workers.dev](https://rasikachavan13-vajra-agentshield-dashboard.rasika13aug.workers.dev)

### Backend

The FastAPI backend is deployed using Render.

API:

[https://agentshield-api-v9pb.onrender.com](https://agentshield-api-v9pb.onrender.com)

### Production considerations

- Configure production Auth0 issuer, audience, and JWKS settings.
- Configure CORS to permit only trusted frontend origins.
- Keep production secrets outside the repository.
- Verify protected API endpoints using valid access tokens.
- Account for the persistence limitations of the configured SQLite storage environment.

The live deployment is separate from the local development environment.

---

## 18. Security Limitations and Scope

AgentShield is a controlled runtime-security prototype and evaluation platform.

Its current implementation has important boundaries:

1. The demonstration uses controlled mock tools and synthetic data.
2. The recorded evaluation is limited to its defined deterministic scenario suite.
3. The evaluation results do not prove universal resistance to prompt injection.
4. Security decisions depend on the policies and enforcement logic implemented in the system.
5. A successful OIDC login does not replace backend authorization.
6. SQLite persistence in an ephemeral hosting environment may not survive instance replacement or restart.
7. Human-review functionality should be understood according to the approval workflows actually implemented.

AgentShield should not be interpreted as a complete production certification or a replacement for a comprehensive security architecture.

---

## 19. Future Roadmap

Potential future engineering improvements include:

- Expanded indirect prompt-injection test coverage.
- More granular tool-level authorization policies.
- Stronger provenance tracking across agent context.
- Persistent production-grade audit storage.
- Expanded human approval workflows.
- Real-time security alerting.
- More advanced threat intelligence integration.
- Multi-agent security coordination.
- Additional integrations with agent frameworks.
- Independent security testing and benchmarking.

---

## 20. Why AgentShield Matters

As AI systems become more autonomous, their ability to act must be accompanied by mechanisms that govern those actions.

An agent should not gain unrestricted authority simply because it can interpret an instruction or generate a tool call.

AgentShield explores a security-first approach in which operations are evaluated, decisions are enforced, and execution evidence remains observable.

Its central design philosophy is simple:

**Trust should be established. Permissions should be explicit. Actions should be controlled.**

---

## 21. Project Information

**Project:** VAJRA AgentShield

**Category:** AI Security / Agent Runtime Protection

**Repository:**
[https://github.com/rasikachavan13/VAJRA_AgentShield](https://github.com/rasikachavan13/VAJRA_AgentShield)

**Live Dashboard:**
[https://rasikachavan13-vajra-agentshield-dashboard.rasika13aug.workers.dev](https://rasikachavan13-vajra-agentshield-dashboard.rasika13aug.workers.dev)

**Backend API:**
[https://agentshield-api-v9pb.onrender.com](https://agentshield-api-v9pb.onrender.com)

---

## 22. Acknowledgements

Built as an exploration of runtime security, policy enforcement, and observability for autonomous AI agents.

---

\<p align="center">   \<img src="assets/images/agentshield-footer.png" alt="VAJRA AgentShield" width="75%"> \</p>

\<p align="center">   \<strong>VAJRA AgentShield\</strong>\<br>   Secure the actions, not just the intelligence. \</p>
