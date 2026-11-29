# JARVIS API notes for the dashboard

This document reflects the routes registered by `create_app()` in `app/main.py` and the request/response contracts in `app/schemas/models.py`. The API is local and has no authentication layer in this implementation.

## Routes

| Method | Path | Request | Success response | Success status | Other statuses |
|---|---|---|---|---:|---|
| `GET` | `/health` | None | JSON object `{"status":"ok"}` | 200 | 500 for an unexpected error |
| `POST` | `/run` | JSON `RunRequest` | `RunCreated` (`run_id`) | 201 | 422 invalid request/repository; 409 active run conflict; 500 unexpected error |
| `GET` | `/status/{run_id}` | Path `run_id` | `RunStatus` (returned by `Engine.get_status`; no explicit FastAPI `response_model`) | 200 | 404 unknown run; 500 unexpected error |
| `GET` | `/events/{run_id}` | Path `run_id`; query `after_seq: int = -1` | `list[AuditEvent]` (returned by `Engine.events`; no explicit FastAPI `response_model`) | 200 | 404 unknown run; 422 invalid query; 500 unexpected error |
| `POST` | `/approve/{run_id}` | JSON `ApprovalRequest` | JSON object `{"accepted": bool}` | 200 | 422 invalid request; an engine rejection is returned as `{"accepted":false}` with 200; 500 unexpected error |
| `POST` | `/kill/{run_id}` | Path `run_id`; no body | `KillResult` | 200 | 404 unknown run; 500 unexpected error |
| `GET` | `/report/{run_id}` | Path `run_id` | `RunReport`, or the degraded validation-error object from `build_report` | 200 | 404 unknown run; 409 run not finished; 500 unexpected error |

The global request-validation handler returns status 422 with `{"error":{"code":"INVALID_REQUEST","message":"Request data is invalid.","recoverable":false}}`. Unexpected exceptions return status 500 with `{"error":{"code":"INTERNAL_ERROR","message":"The request could not be completed.","recoverable":true}}`. Route-specific error bodies are described below.

### Request and response contracts

- `RunRequest`: `repo_path` (non-empty string, max 4096, no NUL), `allow_llm` (strict boolean, default `false`), `max_retries` (strict integer 0–5, default 2), and `budget` (defaults: `max_plans=10`, `max_run_seconds=900`, `tool_timeout_seconds=60`, `test_timeout_seconds=120`).
- `RunCreated`: `run_id`.
- `RunStatus`: `run_id`, `state`, `current_plan_id`, `attempt`, `updated_at`, `error`, `llm_enabled`, `llm_calls_used`, `llm_calls_remaining`, and `stop_requested`.
- `AuditEvent`: `run_id`, `seq`, `type`, `timestamp`, and `payload`.
- `ApprovalRequest`: `plan_id`, `decision` (`APPROVED` or `DENIED`), `decided_by`, and optional `comment` (default empty string).
- `KillResult`: `run_id`, `state`, `confirmed`. `confirmed` can be true only when `state` is `STOPPED`.
- `RunReport`: the validated report contract from `models.py`. A report request while a run is active returns 409 rather than a partial report.

## Dashboard polling and actions

- Poll `GET /status/{run_id}` for current state. `GET /events/{run_id}?after_seq=<last-seq>` can retrieve later audit events; the default cursor is `-1`.
- Approve or deny the currently waiting plan with `POST /approve/{run_id}`. The dashboard should send the `current_plan_id` from status as `plan_id`. The route returns `accepted: false` when the engine rejects the action; it does not expose the rejection reason.
- Request a stop with `POST /kill/{run_id}`. `confirmed` is true only after the run reaches `STOPPED`; if it does not reach that state within the configured wait, the route still returns 200 with the current state and `confirmed: false`.
- Fetch the final report with `GET /report/{run_id}` after the run reaches a terminal state.

## Run states

`IDLE`, `INITIALIZING`, `REPOSITORY_DISCOVERY`, `ANALYZING`, `VERIFYING_FINDINGS`, `PRIORITIZING`, `PLANNING`, `POLICY`, `WAITING_FOR_APPROVAL`, `APPLYING_FIX`, `TESTING`, `RECOVERING`, `ROLLING_BACK`, `COMPLETED`, `FAILED`, `STOPPED`.

Terminal states are `COMPLETED`, `FAILED`, and `STOPPED`. `RETRY` is not a state; retry work is represented by `RECOVERING` followed by `APPLYING_FIX`.

## Requests and examples

These examples follow the request bodies and assertions in `tests/unit/test_api.py` and the report request in `tests/e2e/test_pipeline_e2e.py`. `$runId`, `$repoPath`, and `$planId` are values returned by the API or supplied by the operator.

### `GET /health`

Tested request/response: `GET /health` returns `{"status":"ok"}`.

```powershell
$base = 'http://127.0.0.1:8000'
Invoke-RestMethod -Method Get -Uri "$base/health"
```

### `POST /run`

Test request shape from `test_api.py`: `{"repo_path": str(repo)}`. A successful response is the `RunCreated` object, for example `{"run_id":"<returned-run-id>"}`; the ID is generated per run.

```powershell
$base = 'http://127.0.0.1:8000'
$repoPath = 'C:\path\to\your\git-repository'
$body = @{ repo_path = $repoPath; allow_llm = $false } | ConvertTo-Json
$started = Invoke-RestMethod -Method Post -Uri "$base/run" -ContentType 'application/json' -Body $body
$runId = $started.run_id
```

Invalid or non-Git paths return 422 with code `INVALID_REPOSITORY`; an active run conflict returns 409 with code `RUN_CONFLICT`.

### `GET /status/{run_id}`

The response is the current `RunStatus` JSON object.

```powershell
Invoke-RestMethod -Method Get -Uri "$base/status/$runId"
```

An unknown run returns 404 with code `RUN_NOT_FOUND`.

### `GET /events/{run_id}`

The response is an array of `AuditEvent` objects. If `after_seq` is greater than every stored sequence, the result is an empty array.

```powershell
Invoke-RestMethod -Method Get -Uri "$base/events/$runId`?after_seq=-1"
```

An unknown run returns 404 with code `RUN_NOT_FOUND`.

### `POST /approve/{run_id}`

Tested request from `test_api.py`: `{"plan_id": plan.id, "decision":"DENIED", "decided_by":"tester"}`. The tested accepted response is `{"accepted":true}`. `APPROVED` is sent the same way to approve.

```powershell
$body = @{ plan_id = $planId; decision = 'APPROVED'; decided_by = 'dashboard-user'; comment = '' } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "$base/approve/$runId" -ContentType 'application/json' -Body $body
```

### `POST /kill/{run_id}`

This route takes no body and returns `KillResult`. The API test verifies HTTP 200 and `confirmed: false` when called after the run has already completed.

```powershell
Invoke-RestMethod -Method Post -Uri "$base/kill/$runId"
```

An unknown run returns 404 with code `RUN_NOT_FOUND`.

### `GET /report/{run_id}`

The e2e test calls this route after completion and validates its body as `RunReport`. The sample report generated by that test has `final_state: "COMPLETED"` and 22 confirmed findings.

```powershell
Invoke-RestMethod -Method Get -Uri "$base/report/$runId"
```

An unfinished run returns 409 with code `RUN_IN_PROGRESS`; an unknown run returns 404 with code `RUN_NOT_FOUND`.

## Missing unparameterized paths

There is no `GET /status` route and no `POST /approve` route in `app/main.py`. The implemented routes are `GET /status/{run_id}` and `POST /approve/{run_id}`. No separate route-plan document was present in the inspected API files, so this section reports the unparameterized paths as missing without assuming additional planned endpoints.
