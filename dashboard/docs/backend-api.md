# AgentShield dashboard integration (FastAPI)

The dashboard connects directly to the AgentShield backend. It does not make security decisions.

## Local connection

Start the FastAPI service from the project root:

```powershell
uvicorn backend.main:app --reload
```

In the dashboard, open **Backend** in the top bar, enter `http://127.0.0.1:8000`, choose **Test connection**, then **Save**. The backend allows the Vite development origin on port 5173.

An empty URL means preview/sample-data mode. When a backend URL is configured, API failures are shown as errors; the dashboard does not silently replace failed live requests with sample data.

## Actual backend endpoints

| Method | Path | Dashboard use |
|---|---|---|
| GET | `/health` | Connection status |
| GET | `/audit/stats` | Gateway totals: requests, allowed, blocked, review and high-risk |
| GET | `/audit/logs?limit=100` | Gateway audit table and monitor |
| GET | `/policies` | Policy IDs, names and descriptions |
| POST | `/gateway/evaluate` | Available backend evaluation endpoint (not currently exposed as a dashboard form) |
| POST | `/agent/execute` | Baseline/protected synthetic agent execution |
| GET | `/agent/audit/{run_id}` | Persisted audit events for a specific execution run |
| POST | `/evaluation/run` | Deterministic synthetic evaluation endpoint (available in API; no dedicated dashboard control yet) |
| GET | `/evaluation/latest` | Latest evaluation metrics |
| GET | `/evaluation/history` | Evaluation history endpoint (available in API; no history screen yet) |
| GET | `/evaluation/{evaluation_id}` | Individual evaluation report endpoint |

## Important data limitations

- `/audit/stats` contains gateway request counts, not agent execution totals.
- `/evaluation/latest` contains the deterministic synthetic evaluation metrics. The dashboard displays its baseline attack success, protected attack success, unsafe-operation block rate, false-positive rate and legitimate-task success rate when a report exists.
- The backend does not expose a global execution-run listing, `/traces`, `/reviews`, or `/simulations` endpoint. The dashboard therefore does not pretend those endpoints exist.
- Causal traces returned by `/agent/execute` are available in the dashboard's current browser session. The persisted `/agent/audit/{run_id}` endpoint stores audit summaries, not full causal traces or original document bodies.
- Policy responses currently contain only `id`, `name`, and `description`. The dashboard does not invent enabled state, severity, YAML or human-approval controls.
- The simulator uses the backend's supported synthetic prompt-injection email workflow. It does not claim to execute all of the original dashboard's illustrative scenario payloads.
- All tool effects are inert mock operations. Outbound events are simulated and do not send real email or network traffic.

## Security note

This demonstration backend does not provide user authentication or rate limiting. Do not expose it publicly or connect it to real private data or production tools.
