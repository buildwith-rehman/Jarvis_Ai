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

# Run

Start the local API with:

```powershell
python -m uvicorn app.main:app --reload
```

# Demo

Create a disposable repository and submit its path to the local dashboard or API. The report includes confirmed findings, policy outcomes, approvals, repairs, verification, and rollback evidence. Bandit findings are reported but not auto-fixed.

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

# Project history

TODO: author to fill in real dates.
