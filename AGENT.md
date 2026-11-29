# Agent overview

## Track

Developer Workflow.

## Purpose

JARVIS analyzes a local Git repository, verifies Ruff and Bandit findings, proposes bounded rule-based repairs, runs the repository's tests, and records decisions and results.

## Architecture and tools

- Discovery lists Git-tracked and untracked files while excluding ignored files and protected content.
- Ruff and Bandit run independently. The finding verifier confirms tool findings with repository evidence.
- The planner groups findings into repair plans. Policy can allow, block, or require approval.
- GitRepairer applies patches in isolated Git worktrees, runs tests, and rolls back failed changes.
- FastAPI exposes the local API; Streamlit provides the dashboard; SQLite stores append-only audit events.

## Models and external services

This build uses no LLM and requires no external model API key. Ruff, Bandit, Git, Python, FastAPI, and Streamlit are run locally. See README.md for setup and commands.

## Permissions

The operator supplies a repository root. Plans covered by the approval policy wait for an explicit approval; the operator can request a stop. The API binds to 127.0.0.1 by default.
