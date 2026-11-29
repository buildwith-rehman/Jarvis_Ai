from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from app.orchestrator.engine import Engine
from app.repair.service import GitRepairer
from app.repair.worktree import WorktreeError
from app.schemas import RepairPlan, RepairStrategy, Severity
from app.wiring import build_engine


def test_build_engine_creates_audit_store(tmp_path: Path) -> None:
    engine = build_engine(str(tmp_path / "workspace"))

    assert isinstance(engine, Engine)
    assert (tmp_path / "workspace" / "audit.db").is_file()


def test_build_engine_uses_workspace_environment_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    override = tmp_path / "from-environment"
    monkeypatch.setenv("JARVIS_WORKSPACE", str(override))

    assert isinstance(build_engine(), Engine)
    assert (override / "audit.db").is_file()


def test_git_repairer_refuses_workspace_inside_scanned_repo(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, shell=False)
    plan = RepairPlan(
        id="plan-one",
        finding_ids=["finding-one"],
        files=["sample.py"],
        strategy=RepairStrategy.RULE_BASED,
        description="Apply a bounded Ruff fix.",
        risk=Severity.LOW,
        recipe_id="ruff-fix-F401",
    )

    with pytest.raises(WorktreeError, match="outside the scanned repository"):
        GitRepairer(str(repo / "workspace")).prepare(plan, str(repo))
