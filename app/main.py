"""Local FastAPI surface for the JARVIS orchestration engine.

Start the server with ``--host 127.0.0.1``.
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.audit.store import AuditStore
from app.orchestrator.engine import Engine, EngineError
from app.orchestrator.report import build_report
from app.schemas import (
    ApprovalRequest,
    KillResult,
    RunCreated,
    RunRequest,
    RunState,
)


class _Unwired:
    def __getattr__(self, name: str):
        def missing(*args, **kwargs):
            raise RuntimeError("pipeline not wired")
        return missing


def _default_engine() -> Engine:
    try:
        from app.wiring import build_engine
    except ImportError:
        root = tempfile.mkdtemp(prefix="jarvis-api-")
        ports = _Unwired()
        return Engine(ports, ports, ports, ports, ports, AuditStore(Path(root) / "audit.db"))
    return build_engine()


def _error(code: str, message: str, recoverable: bool, status: int) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": {"code": code, "message": message, "recoverable": recoverable}})


def create_app(engine: Engine | None = None, *, kill_wait_seconds: float = 20.0, report_dir: str | None = None) -> FastAPI:
    service = FastAPI()
    runtime = engine or _default_engine()

    @service.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        return _error("INTERNAL_ERROR", "The request could not be completed.", True, 500)

    @service.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        return _error("INVALID_REQUEST", "Request data is invalid.", False, 422)

    @service.get("/health")
    def health():
        return {"status": "ok"}

    @service.post("/run", status_code=201, response_model=RunCreated)
    def start_run(body: RunRequest):
        path = Path(body.repo_path).expanduser()
        if not path.exists() or not path.is_dir():
            return _error("INVALID_REPOSITORY", "Repository path is invalid.", False, 422)
        try:
            resolved_path = path.resolve()
            check = subprocess.run(
                ["git", "-C", str(resolved_path), "rev-parse", "--show-toplevel"],
                capture_output=True,
                timeout=10,
                check=False,
                shell=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            return _error("INVALID_REPOSITORY", "Repository path is invalid.", False, 422)
        if check.returncode != 0:
            return _error("INVALID_REPOSITORY", "Repository path is invalid.", False, 422)
        repository_root = check.stdout.decode("utf-8", errors="replace").strip()
        if os.path.normcase(os.path.realpath(repository_root)) != os.path.normcase(os.path.realpath(resolved_path)):
            return _error(
                "NOT_A_REPOSITORY_ROOT",
                "repo_path must be the root of a Git repository",
                True,
                422,
            )
        try:
            return RunCreated(run_id=runtime.start_run(body))
        except EngineError:
            return _error("RUN_CONFLICT", "A run is already active for this repository.", True, 409)

    @service.get("/status/{run_id}")
    def status(run_id: str):
        try:
            return runtime.get_status(run_id)
        except EngineError:
            return _error("RUN_NOT_FOUND", "Run was not found.", False, 404)

    @service.get("/events/{run_id}")
    def events(run_id: str, after_seq: int = -1):
        try:
            return runtime.events(run_id, after_seq)
        except EngineError:
            return _error("RUN_NOT_FOUND", "Run was not found.", False, 404)

    @service.post("/approve/{run_id}")
    def approve(run_id: str, body: ApprovalRequest):
        try:
            runtime.approve(run_id, body.plan_id, body.decision, body.decided_by, body.comment)
            return {"accepted": True}
        except EngineError:
            return {"accepted": False}

    @service.post("/kill/{run_id}")
    def kill(run_id: str):
        try:
            runtime.request_stop(run_id)
            state = runtime.wait(run_id, kill_wait_seconds)
            return KillResult(run_id=run_id, state=state, confirmed=state is RunState.STOPPED)
        except EngineError:
            return _error("RUN_NOT_FOUND", "Run was not found.", False, 404)

    @service.get("/report/{run_id}")
    def report(run_id: str):
        try:
            state = runtime.get_status(run_id).state
            if state not in {RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}:
                return _error("RUN_IN_PROGRESS", "Run has not finished.", True, 409)
            finished_state = runtime.wait(run_id, 5.0)
            record = runtime.get_run_record(run_id)
            if (
                finished_state not in {RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}
                or record.finished_at is None
            ):
                return _error("RUN_IN_PROGRESS", "Run has not finished.", True, 409)
            report_data = build_report(record)
            if report_dir is not None:
                destination = Path(report_dir)
                destination.mkdir(parents=True, exist_ok=True)
                (destination / f"{run_id}.json").write_text(json.dumps(report_data.model_dump(mode="json") if hasattr(report_data, "model_dump") else report_data, ensure_ascii=False, indent=2), encoding="utf-8")
            return report_data
        except EngineError:
            return _error("RUN_NOT_FOUND", "Run was not found.", False, 404)

    return service


app = create_app()
