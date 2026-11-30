from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

import pytest

from app.schemas import PlanStatus, RunReport

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server_socket:
        server_socket.bind(("127.0.0.1", 0))
        return int(server_socket.getsockname()[1])


def _wait_for_health(base_url: str, process: subprocess.Popen, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last_error: OSError | None = None
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"uvicorn exited before health check (exit code {process.returncode})")
        try:
            with urlopen(f"{base_url}/health", timeout=1.0) as response:
                if response.status == 200:
                    return
        except (OSError, URLError) as exc:
            last_error = exc
        time.sleep(0.1)
    raise AssertionError(f"uvicorn health check timed out: {last_error}")


def _terminate_process_tree(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    if os.name == "nt":
        taskkill = subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            capture_output=True,
            check=False,
            shell=False,
            timeout=10,
        )
        if taskkill.returncode != 0 and process.poll() is None:
            process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                check=False,
                shell=False,
                timeout=10,
            )
            if process.poll() is None:
                process.kill()
        else:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        process.wait(timeout=5)


@pytest.mark.e2e
def test_live_http_pipeline_smoke(tmp_path: Path) -> None:
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    workspace = tmp_path / "uvicorn-workspace"
    workspace.mkdir()
    environment = os.environ.copy()
    environment["JARVIS_WORKSPACE"] = str(workspace)
    environment["JARVIS_API_URL"] = base_url
    command = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.main:app",
        "--host",
        "127.0.0.1",
        "--port",
        str(port),
    ]

    with tempfile.TemporaryDirectory(prefix="jarvis-http-smoke-") as temporary:
        temporary_root = Path(temporary)
        demo_path = temporary_root / "demo-repo"
        report_path = temporary_root / "smoke-report.json"
        log_path = temporary_root / "uvicorn.log"
        log_stream = log_path.open("w", encoding="utf-8")
        process_options: dict[str, object] = {
            "cwd": PROJECT_ROOT,
            "env": environment,
            "stdout": log_stream,
            "stderr": subprocess.STDOUT,
            "shell": False,
        }
        if os.name == "nt":
            process_options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            process_options["start_new_session"] = True

        server = subprocess.Popen(command, **process_options)
        try:
            _wait_for_health(base_url, server)
            smoke = subprocess.run(
                [sys.executable, "scripts/demo_smoke.py", str(demo_path), str(report_path)],
                cwd=PROJECT_ROOT,
                env=environment,
                capture_output=True,
                check=False,
                shell=False,
                text=True,
                timeout=15 * 60 + 30,
            )
            assert smoke.returncode == 0, f"smoke failed: {smoke.stderr}\n{smoke.stdout}"
            output_lines = dict(
                line.split("=", 1) for line in smoke.stdout.splitlines() if "=" in line
            )
            assert output_lines["FINAL_STATE"] == "COMPLETED"
            assert output_lines["REPORT_DEGRADED"] == "false"
            assert output_lines["REPORT_WRITTEN"] == "true"

            raw_report = report_path.read_text(encoding="utf-8")
            report = RunReport.model_validate_json(raw_report)
            plans_by_directory = {
                directory: next(
                    plan for plan in report.plans
                    if any(path.startswith(f"{directory}/") for path in plan.files)
                )
                for directory in ("lib", "core", "pkg")
            }
            outcomes = {execution.plan_id: execution.status for execution in report.executions}
            assert outcomes[plans_by_directory["lib"].id] is PlanStatus.SUCCEEDED
            assert outcomes[plans_by_directory["core"].id] is PlanStatus.FAILED_ROLLED_BACK
            assert outcomes[plans_by_directory["pkg"].id] is PlanStatus.SUCCEEDED
            printed_outcomes = json.loads(output_lines["PLAN_OUTCOMES"])
            assert printed_outcomes[plans_by_directory["lib"].id] == "SUCCEEDED"
            assert printed_outcomes[plans_by_directory["core"].id] == "FAILED_ROLLED_BACK"
            assert printed_outcomes[plans_by_directory["pkg"].id] == "SUCCEEDED"
            assert int(output_lines["DEMO_APPROVALS_SUBMITTED"]) == len(report.approvals)
            plan_summary = json.loads(output_lines["PLAN_SUMMARY"])
            summary_by_id = {item["plan_id"]: item for item in plan_summary}
            for directory, expected_status in (
                ("lib", "SUCCEEDED"),
                ("core", "FAILED_ROLLED_BACK"),
                ("pkg", "SUCCEEDED"),
            ):
                plan = plans_by_directory[directory]
                assert summary_by_id[plan.id]["status"] == expected_status
                assert summary_by_id[plan.id]["files"] == plan.files
        finally:
            try:
                _terminate_process_tree(server)
            finally:
                log_stream.close()
