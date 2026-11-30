"""Run the real JARVIS pipeline through its HTTP API."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import uuid
from pathlib import Path

import requests

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from trap_pack.build_demo_repo import build_demo_repo

TERMINAL_STATES = {"COMPLETED", "FAILED", "STOPPED"}
POLL_INTERVAL_SECONDS = 1.0
RUN_TIMEOUT_SECONDS = 15 * 60


def _paths(arguments: list[str]) -> tuple[Path, Path]:
    if len(arguments) > 2:
        raise ValueError("usage: demo_smoke.py [demo-destination] [report-path]")
    if arguments:
        destination = Path(arguments[0]).expanduser()
    else:
        destination = Path(tempfile.gettempdir()) / f"jarvis-demo-smoke-{uuid.uuid4().hex[:12]}"
    report_path = Path(arguments[1]).expanduser() if len(arguments) == 2 else Path("report_smoke.json")
    return destination, report_path


def run_smoke(destination: Path, report_path: Path) -> int:
    api_url = os.environ.get("JARVIS_API_URL", "http://127.0.0.1:8000").rstrip("/")
    demo_repo = build_demo_repo(destination)
    session = requests.Session()
    started = session.post(
        f"{api_url}/run",
        json={"repo_path": str(demo_repo), "allow_llm": False},
        timeout=15,
    )
    started.raise_for_status()
    run_id = started.json()["run_id"]

    state_sequence: list[str] = []
    approved_plans: set[str] = set()
    deadline = time.monotonic() + RUN_TIMEOUT_SECONDS
    final_state: str | None = None
    while time.monotonic() < deadline:
        response = session.get(f"{api_url}/status/{run_id}", timeout=15)
        response.raise_for_status()
        status = response.json()
        state = status["state"]
        if not state_sequence or state_sequence[-1] != state:
            state_sequence.append(state)

        if state == "WAITING_FOR_APPROVAL":
            plan_id = status.get("current_plan_id")
            if plan_id and plan_id not in approved_plans:
                approval = session.post(
                    f"{api_url}/approve/{run_id}",
                    json={
                        "plan_id": plan_id,
                        "decision": "APPROVED",
                        "decided_by": "demo-smoke",
                        "comment": "Approve the demo plan.",
                    },
                    timeout=15,
                )
                approval.raise_for_status()
                if approval.json() != {"accepted": True}:
                    raise RuntimeError("approval was not accepted")
                approved_plans.add(plan_id)

        if state in TERMINAL_STATES:
            final_state = state
            break
        time.sleep(POLL_INTERVAL_SECONDS)

    if final_state is None:
        raise TimeoutError("run did not reach a terminal state within 15 minutes")

    report_response = session.get(f"{api_url}/report/{run_id}", timeout=15)
    report_response.raise_for_status()
    report_data = report_response.json()
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    if report_data.get("degraded"):
        confirmed_count = 0
        outcomes: dict[str, str] = {}
        plan_summary: list[dict[str, object]] = []
        report_degraded = True
    else:
        confirmed_count = len(report_data.get("confirmed_findings", []))
        outcomes = {
            execution["plan_id"]: execution["status"]
            for execution in report_data.get("executions", [])
        }
        files_by_plan = {
            plan["id"]: plan.get("files", []) for plan in report_data.get("plans", [])
        }
        plan_summary = [
            {"plan_id": plan_id, "files": files_by_plan.get(plan_id, []), "status": status}
            for plan_id, status in outcomes.items()
        ]
        report_degraded = False

    print("STATE_SEQUENCE=" + " -> ".join(state_sequence))
    print("FINAL_STATE=" + final_state)
    print("PLAN_OUTCOMES=" + json.dumps(outcomes, sort_keys=True))
    print("PLAN_SUMMARY=" + json.dumps(plan_summary, sort_keys=True))
    print("DEMO_APPROVALS_SUBMITTED=" + str(len(approved_plans)))
    print("CONFIRMED_FINDINGS=" + str(confirmed_count))
    print("REPORT_DEGRADED=" + str(report_degraded).lower())
    print("REPORT_WRITTEN=true")

    return 0 if final_state == "COMPLETED" and not report_degraded else 1


def main() -> int:
    try:
        destination, report_path = _paths(sys.argv[1:])
        return run_smoke(destination, report_path)
    except (OSError, RuntimeError, TimeoutError, ValueError, requests.RequestException) as exc:
        print(f"ERROR: smoke run failed ({type(exc).__name__})", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
