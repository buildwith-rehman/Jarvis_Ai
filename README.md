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

Do not use `--reload`, because run state is held in memory and a reload would erase a running run.

Start the dashboard with:

```powershell
streamlit run app/dashboard.py
```

**Approval:** A plan that needs approval waits 10 minutes (600 s) before it is denied as `EXPIRED`.

# Demo

1. Run `python -m trap_pack.build_demo_repo <DEST>`, where `<DEST>` is an empty folder outside this project.
2. Start the API and dashboard as described in [Run](#run).
3. Submit `<DEST>` as the repository path. It must be a clean Git repository root.

The report includes confirmed findings, policy outcomes, approvals, repairs, verification, and rollback evidence. Bandit findings are reported but not auto-fixed.

# Limitations

- No sandbox: tests run the scanned repository's code.
- Local-only operation.
- The audit log is append-only but not tamper-proof.
- The injection scanner detects known patterns only.
- Run state is held in memory.
- Retries are not implemented.
- One run per repository.
- Bandit findings are reported but not auto-fixed.
- No LLM is used in this build.
- The API has no authentication; run it only on 127.0.0.1.

# Project history

Project work window: Friday, November 27, 2026 through Sunday, November 29, 2026.
