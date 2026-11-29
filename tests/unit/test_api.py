from __future__ import annotations

import subprocess
import tempfile

from fastapi.testclient import TestClient

from app.audit.store import AuditStore
from app.main import create_app
from app.orchestrator.engine import Engine
from tests.unit.engine_fakes import (
    FakeAnalyzer,
    FakeDiscovery,
    FakePlanner,
    FakeRepairer,
    FakeVerifier,
)


def _git(path, *args):
    return subprocess.run(["git", "-C", str(path), *args], capture_output=True, text=True, check=True, shell=False)


def _engine(tmp_path, *, approval=False):
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "test@example.invalid")
    _git(repo, "config", "user.name", "Test")
    (repo / "file.py").write_text("x=1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial")
    store = AuditStore(tmp_path / "api-audit.db")
    from tests.unit.engine_fakes import make_plan
    plan = make_plan()
    engine = Engine(FakeDiscovery(str(repo)), FakeAnalyzer(), FakeVerifier(), FakePlanner([plan]), FakeRepairer(), store,
                    policy_plan=(lambda plan, root: __import__("tests.unit.test_engine", fromlist=["_decision"])._decision(plan, __import__("app.schemas", fromlist=["PolicyVerdict"]).PolicyVerdict.NEED_APPROVAL)) if approval else (lambda plan, root: __import__("tests.unit.test_engine", fromlist=["_allow_plan"])._allow_plan(plan, root)))
    return repo, engine, plan


def test_health_run_status_events_report_and_unknown_shapes(tmp_path):
    repo, engine, _ = _engine(tmp_path)
    report_dir = tmp_path / "reports"
    client = TestClient(create_app(engine, report_dir=str(report_dir)))
    assert client.get("/health").json() == {"status": "ok"}
    started = client.post("/run", json={"repo_path": str(repo)}).json()
    run_id = started["run_id"]
    assert engine.wait(run_id, 3).value == "COMPLETED"
    assert client.get(f"/status/{run_id}").status_code == 200
    assert client.get(f"/events/{run_id}").status_code == 200
    report = client.get(f"/report/{run_id}")
    assert report.status_code == 200
    assert (report_dir / f"{run_id}.json").exists()
    assert client.get("/status/run-missing").json()["error"]["code"] == "RUN_NOT_FOUND"
    assert client.get("/report/run-missing").status_code == 404


def test_invalid_non_git_run_is_422_and_error_envelope(tmp_path):
    client = TestClient(create_app(engine=_engine(tmp_path)[1]))
    with tempfile.TemporaryDirectory(prefix="jarvis-nongit-") as non_git:
        response = client.post("/run", json={"repo_path": non_git})
    assert response.status_code == 422
    assert set(response.json()) == {"error"}
    assert set(response.json()["error"]) == {"code", "message", "recoverable"}


def test_approval_and_kill_endpoint_results(tmp_path):
    repo, engine, plan = _engine(tmp_path, approval=True)
    client = TestClient(create_app(engine, kill_wait_seconds=3))
    run_id = client.post("/run", json={"repo_path": str(repo)}).json()["run_id"]
    import time
    deadline = time.monotonic() + 2
    while engine.get_status(run_id).state.value != "WAITING_FOR_APPROVAL" and time.monotonic() < deadline:
        time.sleep(0.01)
    accepted = client.post(f"/approve/{run_id}", json={"plan_id": plan.id, "decision": "DENIED", "decided_by": "tester"})
    assert accepted.json() == {"accepted": True}
    assert engine.wait(run_id, 3).value == "COMPLETED"
    kill = client.post(f"/kill/{run_id}")
    assert kill.status_code == 200
    assert kill.json()["confirmed"] is False
    assert client.post("/kill/run-missing").status_code == 404
