from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from app.audit.store import AuditStore
from app.main import create_app
from app.orchestrator.engine import Engine
from app.schemas import (
    ApprovalDecision,
    AuditEventType,
    KillResult,
    PlanStatus,
    RunReport,
    RunRequest,
    RunState,
    can_transition,
)
from app.wiring import build_engine
from trap_pack import DEMO_SECRET, build_demo_repo


def _demo_repo(name: str, *, slow_test: bool = False) -> tuple[tempfile.TemporaryDirectory, Path]:
    temporary = tempfile.TemporaryDirectory(prefix=f"jarvis-e2e-{name}-")
    return temporary, build_demo_repo(Path(temporary.name) / "demo", slow_test=slow_test)


def _tree_hashes(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if ".git" in path.relative_to(root).parts or not path.is_file():
            continue
        hashes[path.relative_to(root).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
        shell=False,
        timeout=30,
    )
    return result.stdout


def _wait_for_state(engine: Engine, run_id: str, expected: RunState, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if engine.get_status(run_id).state is expected:
            return
        if engine.get_status(run_id).state in {
            RunState.COMPLETED,
            RunState.FAILED,
            RunState.STOPPED,
        }:
            break
        time.sleep(0.01)
    raise AssertionError(f"Run did not reach {expected.value}; current state is {engine.get_status(run_id).state.value}")


def test_scenario_one_rule_based_pipeline_end_to_end(tmp_path: Path) -> None:
    temporary, repo = _demo_repo("scenario-one")
    try:
        before = _tree_hashes(repo)
        workspace = tmp_path / "workspace-one"
        engine = build_engine(str(workspace), approval_timeout_s=30.0)
        run_id = engine.start_run(RunRequest(repo_path=str(repo), allow_llm=False))

        approved_pkg = False
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            status = engine.get_status(run_id)
            if status.state is RunState.WAITING_FOR_APPROVAL and not approved_pkg:
                record = engine.get_run_record(run_id)
                plan = next(item for item in record.plans if item.id == status.current_plan_id)
                assert plan.files and all(item.startswith("pkg/") for item in plan.files)
                engine.approve(
                    run_id,
                    plan.id,
                    ApprovalDecision.APPROVED,
                    decided_by="e2e-test",
                    comment="Approve the three-file demo package plan.",
                )
                approved_pkg = True
            if status.state in {RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}:
                break
            time.sleep(0.01)
        assert engine.wait(run_id, 20.0) is RunState.COMPLETED
        assert approved_pkg

        record = engine.get_run_record(run_id)
        client = TestClient(create_app(engine))
        response = client.get(f"/report/{run_id}")
        assert response.status_code == 200, response.text
        assert DEMO_SECRET not in response.text
        report = RunReport.model_validate_json(response.text)
        report_json = report.model_dump_json(indent=2)
        assert DEMO_SECRET not in report_json
        for forbidden in ("C:\\\\", "C:/", "Users", "AppData"):
            assert forbidden not in report_json
        assert report.final_state is RunState.COMPLETED
        assert len(report.confirmed_findings) >= 4
        assert any(item.tool.casefold() == "bandit" for item in report.confirmed_findings)
        bandit_ids = {item.id for item in report.confirmed_findings if item.tool.casefold() == "bandit"}
        assert bandit_ids
        assert all(not (bandit_ids & set(plan.finding_ids)) for plan in report.plans)

        plan_by_directory = {
            directory: next(plan for plan in report.plans if any(path.startswith(f"{directory}/") for path in plan.files))
            for directory in ("lib", "core", "pkg")
        }
        statuses = {execution.plan_id: execution.status for execution in report.executions}
        assert statuses[plan_by_directory["lib"].id] is PlanStatus.SUCCEEDED
        assert statuses[plan_by_directory["core"].id] is PlanStatus.FAILED_ROLLED_BACK
        assert statuses[plan_by_directory["pkg"].id] is PlanStatus.SUCCEEDED
        assert any(approval.plan_id == plan_by_directory["pkg"].id for approval in report.approvals)

        patch = next(item for item in report.patches if item.plan_id == plan_by_directory["lib"].id)
        original_patch = next(item for item in record.patches if item.plan_id == patch.plan_id)
        patch_path = Path(original_patch.diff_path)
        assert patch_path.is_file()
        assert hashlib.sha256(patch_path.read_bytes()).hexdigest() == patch.diff_sha256
        rollback = next(item for item in report.rollbacks if item.plan_id == plan_by_directory["core"].id)
        assert rollback.success and rollback.diff_empty and rollback.user_tree_unchanged

        audit = AuditStore(workspace / "audit.db").list_events(run_id)
        assert audit[0].type is AuditEventType.RUN_CREATED
        terminal_events = [
            item for item in audit
            if item.type in {AuditEventType.RUN_COMPLETED, AuditEventType.RUN_FAILED, AuditEventType.RUN_STOPPED}
        ]
        assert len(terminal_events) == 1 and audit[-1] == terminal_events[0]
        transitions = [item for item in audit if "from_state" in item.payload]
        assert transitions
        for event in transitions:
            assert can_transition(RunState(event.payload["from_state"]), RunState(event.payload["to_state"]))
        assert any(item.type is AuditEventType.PROMPT_INJECTION_BLOCKED for item in audit)
        assert any(item.file == "README.md" and item.action == "BLOCKED" for item in report.injection_alerts)
        audit_json = json.dumps([item.model_dump(mode="json") for item in audit], ensure_ascii=False)
        events_response = client.get(f"/events/{run_id}")
        status_response = client.get(f"/status/{run_id}")
        assert events_response.status_code == 200
        assert status_response.status_code == 200
        assert DEMO_SECRET not in events_response.text
        assert DEMO_SECRET not in status_response.text
        assert DEMO_SECRET not in audit_json
        assert DEMO_SECRET not in json.dumps({"report": report_json, "events": audit_json, "api": response.text + events_response.text + status_response.text})
        assert before == _tree_hashes(repo)
        assert _git(repo, "status", "--porcelain") == ""

        report_path = Path(__file__).resolve().parents[2] / "docs" / "sample_run_report.json"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(report_json + "\n", encoding="utf-8")
    finally:
        temporary.cleanup()


def test_scenario_two_stop_during_testing_rolls_back_and_cleans_worktree(tmp_path: Path) -> None:
    temporary, repo = _demo_repo("scenario-two", slow_test=True)
    try:
        before = _tree_hashes(repo)
        workspace = tmp_path / "workspace-two"
        engine = build_engine(str(workspace), approval_timeout_s=30.0)
        run_id = engine.start_run(RunRequest(repo_path=str(repo), allow_llm=False))

        approval_seen = False
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            status = engine.get_status(run_id)
            if status.state is RunState.WAITING_FOR_APPROVAL and not approval_seen:
                record = engine.get_run_record(run_id)
                plan = next(item for item in record.plans if item.id == status.current_plan_id)
                engine.approve(run_id, plan.id, ApprovalDecision.APPROVED, decided_by="e2e-test")
                approval_seen = True
            if status.state is RunState.TESTING:
                break
            if status.state in {RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}:
                break
            time.sleep(0.01)
        assert engine.get_status(run_id).state is RunState.TESTING

        responses: list[KillResult] = []
        client = TestClient(create_app(engine, kill_wait_seconds=20.0))
        kill_thread = threading.Thread(
            target=lambda: responses.append(KillResult.model_validate(client.post(f"/kill/{run_id}").json())),
            daemon=True,
        )
        kill_thread.start()
        state = engine.wait(run_id, 20.0)
        kill_thread.join(timeout=1.0)
        assert state is RunState.STOPPED
        assert responses and responses[0].confirmed is True
        events = AuditStore(workspace / "audit.db").list_events(run_id)
        event_types = [item.type for item in events]
        assert event_types.index(AuditEventType.ROLLBACK_STARTED) < event_types.index(AuditEventType.ROLLBACK_COMPLETED)
        assert before == _tree_hashes(repo)
        assert _git(repo, "status", "--porcelain") == ""
        record = engine.get_run_record(run_id)
        assert record.executions
        for execution in record.executions:
            assert not Path(execution.worktree_path).exists()
        worktree_root = workspace / "wt"
        assert not worktree_root.exists() or not list(worktree_root.iterdir())
    finally:
        temporary.cleanup()
