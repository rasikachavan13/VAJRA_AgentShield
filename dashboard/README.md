# VAJRA AgentShield Dashboard

A dark cybersecurity operations dashboard for the AgentShield project. The original visual system and page layout have been preserved while the API adapter was aligned with the actual FastAPI backend in the `backend/` directory of the parent project.

## Run locally

From the dashboard directory:

```powershell
npm install
npm run dev
```

Start the backend separately from the parent project root:

```powershell
uvicorn backend.main:app --reload
```

In the dashboard, open **Backend** in the top bar, enter `http://127.0.0.1:8000`, test the connection and save it.

## Live integration

The dashboard now uses the backend's actual routes:

- `GET /health`
- `GET /audit/stats`
- `GET /audit/logs`
- `GET /policies`
- `POST /agent/execute`
- `GET /agent/audit/{run_id}`
- `GET /evaluation/latest`

The simulator runs the backend's supported synthetic prompt-injection email workflow in baseline and protected modes. Execution audit details are loaded by run ID. Latest deterministic evaluation metrics are displayed when an evaluation report exists.

## Known backend limitations shown honestly in the UI

- There is no global agent execution history endpoint, so the monitor shows gateway audit records rather than pretending to be a complete agent execution stream.
- Causal traces are available from actual `/agent/execute` responses in the current browser session. Full causal traces and original content are not persisted by the audit endpoint.
- Policy API responses expose only policy ID, name and description. The UI does not invent enabled state, severity, YAML or approval controls.
- Human approval, review, and generic simulation endpoints are not part of the current backend API.
- Time-bucketed activity is not exposed by the backend.
- The tool environment is inert and outbound actions are simulated only.

See `docs/backend-api.md` for the integration contract and limitations.
