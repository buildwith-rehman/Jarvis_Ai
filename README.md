# Overview

JARVIS AI scans a local Git repository, reports verified code findings, and can apply bounded rule-based repairs in temporary Git worktrees.

# Architecture

Repository discovery builds a safe file context. Ruff and Bandit analyze independently, the finding verifier confirms tool evidence, the planner groups repairs, policy gates risky plans, GitRepairer applies approved patches, and SQLite stores append-only audit events.

# Install

Use Python 3.11 or newer, create and activate a virtual environment, then install the pinned dependencies:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Linux/macOS:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

# Run

Start the local API with:

```powershell
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

If the `python` command is unavailable in PowerShell, run `.\.venv\Scripts\python.exe` instead.

Do not use `--reload`, because run state is held in memory and a reload would erase a running run.

Start the dashboard with:

```powershell
python -m streamlit run app/dashboard.py
```

The dashboard reads `JARVIS_API_URL`, which defaults to `http://127.0.0.1:8000`.
The API reads `JARVIS_WORKSPACE`; set it to a short writable path such as `C:\jarvis` if Windows path-length limits affect worktree creation.

**Approval:** A plan that needs approval waits 10 minutes (600 s) before it is denied as `EXPIRED`.

# Demo

1. Run `python -m trap_pack.build_demo_repo <DEST>`, where `<DEST>` is an empty folder outside this project.
2. Start the API and dashboard as described in [Run](#run).
3. Submit `<DEST>` as the repository path. It must be a clean Git repository root.

For the scripted smoke run, start the API and then run:

```powershell
python scripts/demo_smoke.py
```

The script creates its demo repository outside the project and writes `report_smoke.json` in the current directory. It prints plan file/status summaries and the number of approvals submitted by the demo harness. The harness automatically approves approval-gated plans only in its generated disposable demo repository; this is not a human approval and must not be presented as one.

# Test

Run the unit tests:

```powershell
python -m pytest tests/unit -q
```

Run unit and end-to-end tests:

```powershell
python -m pytest tests -q
```

If pytest cannot create its temporary directory, add `--basetemp=work/pytest-tmp`.

The report includes confirmed findings, policy outcomes, approvals, repairs, verification, and rollback evidence. Bandit findings are reported but not auto-fixed.

# Limitations

- No sandbox: tests run the scanned repository's code.
- Local-only operation; the API binds to `127.0.0.1`.
- The audit log is append-only but not tamper-proof.
- The injection scanner detects known patterns only.
- Run state is held in memory; only the audit log survives an API restart.
- Failed verification is rolled back; automatic retries are not implemented.
- One active run per repository; use the API locally on `127.0.0.1`.
- Bandit findings are reported but not auto-fixed.
- `allow_llm` is ignored; no LLM is used in this build.
- Bandit reports zero medium/high findings and 29 low findings (B404/B603/B607) in controlled subprocess calls using argument lists without a shell.
- Requires Git and Python 3.11 or newer on Windows or Linux.
- The API has no authentication; run it only on 127.0.0.1.
- The dashboard is covered by automated tests; a manual browser walkthrough has not been completed.
- The checked-in Trap Pack tests use the project's generated demo repository; results from the official Agentware Trap Pack are not included.
- Tested on Windows; Linux not verified.

# Project history

Planning began on 25 November 2026. Project implementation began at the official Agentware kickoff on 27 November 2026 at 18:00 UTC (11:00 PM PKT), and work was completed on 29 November 2026. The official 72-hour build window ended on 30 November 2026 at 18:00 UTC (11:00 PM PKT). JARVIS was built with OpenAI Codex under the team's review; no LLM runs inside JARVIS itself.

