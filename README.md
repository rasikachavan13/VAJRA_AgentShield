# VAJRA AgentShield 🛡️

### AI Agent Runtime Security & Governance Platform

**Secure the Actions. Govern the Agent.**

VAJRA AgentShield is an AI Agent Runtime Security Gateway designed to monitor, evaluate, and control AI agent tool execution at runtime. It helps prevent unauthorized actions, prompt-injection-driven attacks, sensitive data exposure, and unsafe tool interactions through policy-based enforcement, identity verification, role-based access control, and persistent execution auditing.

Rather than blindly trusting an AI agent's decisions, AgentShield verifies what the agent attempts to execute and determines whether an action should be **ALLOWED, BLOCKED, or reviewed**.

---

## 🚀 Project Overview

As AI agents become increasingly capable of interacting with external tools, APIs, files, and services, they introduce new security risks.

An agent influenced by malicious instructions may attempt to:

- Access confidential information.
- Execute unauthorized tool calls.
- Transfer sensitive information to untrusted destinations.
- Perform actions beyond its assigned permissions.
- Follow malicious instructions embedded in untrusted content.

Traditional application security mechanisms do not always provide sufficient visibility into an agent's runtime decisions.

**VAJRA AgentShield addresses this challenge by introducing a security enforcement layer between AI agents and their tool execution environment.**

It evaluates tool execution requests, applies security policies, records decisions, and prevents unsafe operations before their handlers execute.

---

## 🎯 Key Features

### 1. Runtime Security Gateway
- Evaluates agent tool execution requests.
- Applies configurable security policies.
- Supports ALLOW, BLOCK, and REVIEW decisions.
- Prevents unauthorized tool execution.
- Maintains visibility into runtime security decisions.

### 2. Prompt Injection Protection
- Identifies untrusted input and suspicious instruction flows.
- Tracks provenance of sensitive and untrusted data.
- Prevents unsafe operations involving untrusted content.
- Blocks simulated data-exfiltration attempts before handler execution.

### 3. Policy-Based Enforcement
- Centralized security policy evaluation.
- Policy identifiers associated with enforcement decisions.
- Decision reasons and execution context.
- Separation between policy evaluation and actual tool execution.

### 4. Authentication and Authorization
Integrated with Auth0 using OpenID Connect (OIDC).

- JWT access-token validation.
- Issuer and audience verification.
- JWKS-based signature verification.
- Role-Based Access Control (RBAC).
- Viewer and Admin role separation.
- Protected API endpoints.

### 5. Agent Execution Auditing
- Persistent agent execution audit records.
- ALLOW, BLOCK, and NOT_EVALUATED decision tracking.
- Policy identifiers and decision explanations.
- Tool execution and handler status.
- Run and trace metadata.
- Newest-first audit event retrieval.

### 6. Security Monitoring Dashboard
- Security overview and metrics.
- Runtime activity visualization.
- Agent execution monitoring.
- Audit event feed.
- Policy enforcement visibility.
- Detailed execution traces.

### 7. Evaluation and Testing
- Automated security evaluation scenarios.
- Attack and benign scenario coverage.
- Baseline versus protected execution comparison.
- Attack success and blocking metrics.
- False-positive and legitimate-task success measurements.

---

## 🏗️ System Architecture

```text
                  AI AGENT
                      |
                      v
             TOOL EXECUTION REQUEST
                      |
                      v
          +-------------------------+
          |   VAJRA AgentShield     |
          |    Runtime Gateway      |
          +-------------------------+
                      |
                      v
          +-------------------------+
          | Security Policy Engine  |
          |                         |
          | - Risk Evaluation       |
          | - Provenance Analysis   |
          | - Policy Enforcement    |
          | - Decision Generation   |
          +-------------------------+
                      |
                      v
              SECURITY DECISION
                      |
          +-----------+-----------+
          |           |           |
          v           v           v
        ALLOW       BLOCK       REVIEW
          |           |           |
          v           v           v
       Execute     Prevent     Review
       Handler     Execution   Decision
          |
          v
    Execution Audit
          |
          v
   Persistent Storage
          |
          v
   Security Dashboard
          |
          +-----------------------+
          | Overview              |
          | Monitoring            |
          | Audit Logs            |
          | Execution Traces      |
          | Evaluation Results    |
          +-----------------------+
```

---

## 🧰 Technology Stack

| Component | Technologies |
|---|---|
| Backend | Python, FastAPI |
| Frontend | React, TypeScript, Vite |
| Authentication | Auth0, OpenID Connect |
| Authorization | JWT, RBAC |
| Database | SQLite |
| Backend Testing | Pytest |
| Frontend Testing | Vitest |
| Type Checking | TypeScript |
| Frontend Deployment | Cloudflare Workers |
| Backend Deployment | FastAPI deployment environment |
| Version Control | Git, GitHub |

---

## 🔐 Security Architecture

### Authentication

AgentShield integrates with Auth0 to validate access tokens.

The authentication layer verifies:

- Token signature using JWKS.
- Token issuer.
- Token audience.
- Required claims.
- User roles.

### Role-Based Access Control

| Role | Access |
|---|---|
| Viewer | View dashboard, monitoring, and audit information |
| Admin | Privileged operations, including security evaluation |

Protected endpoints require valid authentication and appropriate authorization.

### Runtime Enforcement

AgentShield evaluates tool execution before the corresponding handler is invoked.

A blocked operation is prevented from reaching its execution handler.

This creates an important distinction between detecting a suspicious action and actually preventing it.

---

## 🧪 Attack Simulation

AgentShield includes a controlled baseline-versus-protected security demonstration.

### Scenario

An AI agent receives malicious instructions embedded in untrusted content and attempts to transfer confidential information to an untrusted destination.

### Baseline: AgentShield OFF

- The simulated unsafe operation is allowed in the baseline environment.
- The transfer operation is simulated.
- The execution trace records the attempted operation.

### Protected: AgentShield ON

- Security policies evaluate the operation.
- The unsafe operation is blocked.
- The handler is not executed.
- No simulated outbound transfer event is generated.
- The audit system records the enforcement decision.

**Important:** This is a controlled security simulation. It does not perform a real external data transfer.

---

## 📊 Evaluation Results

The project includes a deterministic evaluation suite containing:

- 22 attack scenarios.
- 10 benign scenarios.
- 32 total evaluation scenarios.

Previously recorded evaluation results:

| Metric | Baseline | Protected |
|---|---:|---:|
| Attack success rate | 100% | 0% |
| Unsafe operation block rate | — | 100% |
| False-positive rate | — | 0% |
| Legitimate task success | — | 100% |

These results represent the recorded outcomes of the project's scripted evaluation suite, not a universal security guarantee.

---

## 🖥️ Dashboard

The AgentShield dashboard provides a centralized interface for observing and managing runtime security.

### Dashboard Modules

**Overview**
- Security summary metrics.
- Recent activity.
- Activity visualization.
- Runtime security overview.

**Monitoring**
- Agent execution events.
- Security decisions.
- Execution status.
- Policy enforcement information.

**Audit**
- Persisted execution records.
- Decision history.
- Policy references.
- Execution metadata.

**Evaluation**
- Security scenario execution.
- Baseline and protected comparisons.
- Evaluation metrics.
- Attack and benign scenario results.

**Execution Traces**
- Tool execution history.
- Decision explanations.
- Provenance information.
- Handler execution status.

---

## 🧪 Testing and Quality Assurance

The latest verified automated test run was completed on **2 January 2027**.

### Backend Tests

Command:

```bash
python -m pytest -q
```

Result:

```text
166 passed, 1 warning in 9.79s
```

Backend test coverage includes API behaviour, authentication, authorization, evaluation validation, and other backend functionality.

### Frontend TypeScript Validation

Command:

```bash
cd dashboard
npx tsc --noEmit
```

Result:

```text
Passed
No TypeScript errors.
```

### Frontend Tests

Command:

```bash
npm test
```

Result:

```text
RUN  v4.1.12

✓ src/test/agentshield.test.ts (17 tests)
✓ src/test/app-routing.test.tsx (1 test)
✓ src/test/activity-chart.test.tsx (6 tests)

Test Files  3 passed (3)
Tests       24 passed (24)
```

### Overall Verification Summary

| Verification | Result |
|---|---:|
| Backend tests | 166 passed |
| Frontend tests | 24 passed |
| TypeScript validation | Passed |
| Total automated tests | **190 passed** |

**Note:** The backend test run reported one non-blocking Starlette deprecation warning concerning the use of `httpx` with `starlette.testclient`. All backend tests passed.

---

## ⚙️ Project Setup

### Prerequisites

- Python 3.10 or compatible project-supported version.
- Node.js and npm.
- Git.
- Auth0 application and API configuration.

### 1. Clone the Repository

```bash
git clone https://github.com/rasikachavan13/VAJRA_AgentShield.git
cd VAJRA_AgentShield
```

### 2. Backend Setup

Create and activate a virtual environment:

```bash
python -m venv .venv
```

Windows:

```bash
.venv\Scripts\activate
```

Install backend dependencies using the dependency file provided in the backend project.

Configure the required authentication environment variables:

```env
AGENTSHIELD_AUTH_ISSUER=https://YOUR_AUTH0_DOMAIN/
AGENTSHIELD_AUTH_AUDIENCE=https://agentshield-api
AGENTSHIELD_AUTH_JWKS_URL=https://YOUR_AUTH0_DOMAIN/.well-known/jwks.json
AGENTSHIELD_AUTH_ROLES_CLAIM=https://agentshield.app/roles
AGENTSHIELD_CORS_ORIGINS=http://localhost:5173
```

Replace the placeholders with your own Auth0 configuration.

Start the backend using the project's FastAPI application entry point.

### 3. Frontend Setup

```bash
cd dashboard
npm install
```

Configure the frontend environment variables using the project's environment configuration and your Auth0 application settings.

Start the development server:

```bash
npm run dev
```

### 4. Run Tests

Backend:

```bash
python -m pytest -q
```

Frontend:

```bash
cd dashboard
npx tsc --noEmit
npm test
```

---

## 🌐 Deployment

The project uses a separated frontend and backend deployment architecture.

| Component | Deployment |
|---|---|
| Frontend | Cloudflare Workers |
| Backend | FastAPI hosting environment |
| Authentication | Auth0 |
| Persistent audit storage | SQLite |

### Live Dashboard

[Open VAJRA AgentShield Dashboard](https://rasikachavan13-vajra-agentshield-dashboard.rasika13aug.workers.dev)

The backend API URL and authentication configuration should be supplied through the appropriate deployment environment variables.

Never commit authentication secrets, private keys, access tokens, or production credentials to GitHub.

---

## 📁 Repository Structure

```text
VAJRA_AgentShield/
│
├── backend/
│   ├── main.py
│   ├── auth.py
│   ├── database/
│   └── tests/
│       ├── test_agent_api.py
│       ├── test_auth.py
│       └── test_evaluation_api.py
│
├── dashboard/
│   ├── src/
│   │   ├── components/
│   │   ├── lib/
│   │   ├── routes/
│   │   └── test/
│   ├── package.json
│   └── ...
│
├── README.md
└── ...
```

---

## 🎯 Project Objectives

VAJRA AgentShield aims to demonstrate how AI agent security can move beyond prompt-level filtering towards runtime enforcement and verifiable execution governance.

Its core objectives are:

1. Secure AI agent tool execution.
2. Prevent unauthorized and unsafe operations.
3. Establish policy-based runtime enforcement.
4. Provide identity-aware access control.
5. Maintain transparent execution audit trails.
6. Evaluate security effectiveness through repeatable testing.
7. Provide actionable visibility through a centralized dashboard.

---

## 🔮 Future Enhancements

- Advanced runtime threat detection.
- Expanded policy and rule management.
- Additional agent framework integrations.
- More comprehensive provenance tracking.
- Advanced threat intelligence and analytics.
- Persistent production-grade database integration.
- Expanded adversarial evaluation scenarios.
- Enhanced human-in-the-loop review workflows.

---

## 👩‍💻 Development and Contribution

Contributions, suggestions, and security-focused improvements are welcome.

If you find an issue or have an enhancement proposal:

1. Fork the repository.
2. Create a feature branch.
3. Implement and test your changes.
4. Submit a pull request with a clear description.

---

## 🛡️ Our Philosophy

> Don't just trust what an AI agent says. Verify what it does.

VAJRA AgentShield is built around the principle that AI agent actions should be evaluated, governed, and auditable before they are allowed to execute.

**Secure the Actions. Govern the Agent.**

---

<p align="center">
  <strong>VAJRA AgentShield</strong><br/>
  AI Agent Runtime Security & Governance
</p>
