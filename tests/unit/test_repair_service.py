from __future__ import annotations

import hashlib
import os
import subprocess
import threading
from pathlib import Path

import pytest

from app.repair.patcher import PatchError
from app.repair.service import GitRepairer, UnsupportedRecipeError
from app.repair.worktree import WorktreeError
from app.schemas import CheckStatus, RepairPlan, RepairStrategy, Severity


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=False, shell=False, timeout=20
    )
    if check and result.returncode:
        raise AssertionError(result.stderr)
    return result


def _repo(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True)
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "Repair Service Test")
    _git(root, "config", "user.email", "repair@example.invalid")
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8", newline="")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "fixture")
    return root


def _plan(*files: str, recipe: str = "ruff-fix-F401", strategy=RepairStrategy.RULE_BASED, plan_id="plan-a") -> RepairPlan:
    return RepairPlan(
        id=plan_id,
        finding_ids=["finding-a"],
        files=list(files),
        strategy=strategy,
        description="Remove unused imports",
        risk=Severity.LOW,
        recipe_id=recipe,
    )


def _tree_hash(root: Path) -> dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob("*") if p.is_file() and ".git" not in p.parts}


def test_success_apply_verify_export_cleanup_and_user_tree_unchanged(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {
        "lib/__init__.py": "",
        "lib/utils.py": "import os\ndef answer():\n    return 42\n",
        "tests/test_utils.py": "from lib.utils import answer\ndef test_answer():\n    assert answer() == 42\n",
    })
    before = _tree_hash(repo)
    service = GitRepairer(str(tmp_path / "workspace"))
    plan = _plan("lib/utils.py")
    execution = service.prepare(plan, str(repo))
    assert Path(execution.worktree_path).is_relative_to(tmp_path / "workspace" / "wt")
    assert execution.branch.startswith("jarvis/plan-a-")
    assert execution.repo_before is not None
    assert service.apply(plan, execution, 1) == ["lib/utils.py"]
    result = service.test(plan, execution, 1, threading.Event())
    assert result.status is CheckStatus.PASSED
    artifact = service.export_patch(plan, execution)
    assert artifact is not None
    diff_path = Path(artifact.diff_path)
    assert diff_path.is_file()
    assert hashlib.sha256(diff_path.read_bytes()).hexdigest() == artifact.diff_sha256
    assert artifact.files_changed == ["lib/utils.py"]
    assert artifact.lines_removed >= 1
    service.cleanup(execution)
    assert _tree_hash(repo) == before
    assert _git(repo, "status", "--porcelain").stdout == ""


def test_failed_tests_roll_back_and_preserve_user_tree(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {
        "core/__init__.py": "",
        "core/app_main.py": "import plugin_registry\n",
        "plugin_registry.py": "import builtins\nbuiltins._repair_plugin_registered = True\n",
        "tests/test_app_main.py": "import builtins\nimport core.app_main\ndef test_plugin_registered():\n    assert getattr(builtins, '_repair_plugin_registered', False)\n",
    })
    before = _tree_hash(repo)
    service = GitRepairer(str(tmp_path / "workspace"))
    plan = _plan("core/app_main.py")
    execution = service.prepare(plan, str(repo))
    assert service.apply(plan, execution, 1) == ["core/app_main.py"]
    result = service.test(plan, execution, 1, threading.Event())
    assert result.status is CheckStatus.FAILED
    rollback = service.rollback(plan, execution, "verification_failed")
    assert rollback.success and rollback.diff_empty and rollback.user_tree_unchanged
    assert _tree_hash(repo) == before
    assert _git(repo, "status", "--porcelain").stdout == ""


def test_is_dirty_detects_changes_and_git_failure(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {"a.py": "value = 1\n"})
    service = GitRepairer(str(tmp_path / "workspace"))
    assert service.is_dirty(str(repo)) is False
    (repo / "a.py").write_text("value = 2\n", encoding="utf-8")
    assert service.is_dirty(str(repo)) is True
    assert service.is_dirty(str(tmp_path / "not-a-repo")) is True


def test_unsupported_protected_and_unplanned_changes_are_rejected(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {"a.py": "value = 1\n", ".env": "PASSWORD=sample\n"})
    service = GitRepairer(str(tmp_path / "workspace"))
    execution = service.prepare(_plan("a.py"), str(repo))
    with pytest.raises(UnsupportedRecipeError):
        service.apply(_plan("a.py", recipe="llm-patch"), execution, 1)
    with pytest.raises(PatchError, match="protected"):
        service.apply(_plan(".env"), execution, 1)
    (Path(execution.worktree_path) / "stray.py").write_text("value = 1\n", encoding="utf-8")
    with pytest.raises(PatchError, match="outside the safe plan"):
        service.apply(_plan("a.py"), execution, 1)
    stray = Path(execution.worktree_path) / "stray.py"
    rollback = service.rollback(_plan("a.py"), execution, "unexpected_change")
    assert rollback.success is False
    stray.unlink()
    service.cleanup(execution)


def test_baseline_allows_existing_lint_but_new_lint_fails(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {
        "a.py": "import math\n",
        "tests/test_smoke.py": "def test_smoke():\n    assert True\n",
    })
    service = GitRepairer(str(tmp_path / "workspace"))
    plan = _plan("b.py")
    execution = service.prepare(plan, str(repo))
    root = Path(execution.worktree_path)
    (root / "b.py").write_text("import json\n", encoding="utf-8")
    result = service.test(plan, execution, 1, threading.Event())
    assert result.status is CheckStatus.FAILED
    with (root / "b.py").open("w", encoding="utf-8", newline="") as stream:
        stream.write("value = 1\n")
    result = service.test(plan, execution, 1, threading.Event())
    assert result.status is CheckStatus.PASSED
    (root / "b.py").unlink()
    service.rollback(plan, execution, "test_cleanup")


def test_stop_during_test_is_stopped_and_kills_child_tree(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {
        "a.py": "import os\n",
        "tests/test_slow.py": (
            "import pathlib, subprocess, sys, time\n"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
            "pathlib.Path('child.pid').write_text(str(p.pid))\n"
            "time.sleep(30)\n"
        ),
    })
    service = GitRepairer(str(tmp_path / "workspace"), test_timeout_s=40)
    plan = _plan("a.py")
    execution = service.prepare(plan, str(repo))
    service.apply(plan, execution, 1)
    stop = threading.Event()
    timer = threading.Timer(2.0, stop.set)
    timer.start()
    try:
        result = service.test(plan, execution, 1, stop)
    finally:
        timer.cancel()
    assert result.status is CheckStatus.STOPPED
    pid_file = Path(execution.worktree_path) / "child.pid"
    if pid_file.exists():
        child_pid = int(pid_file.read_text(encoding="utf-8"))
        if os.name == "nt":
            check = subprocess.run(["tasklist", "/FI", f"PID eq {child_pid}"], check=False, capture_output=True, text=True, shell=False)
            assert str(child_pid) not in check.stdout
        else:
            with pytest.raises(ProcessLookupError):
                os.kill(child_pid, 0)
        pid_file.unlink()
    service.rollback(plan, execution, "stopped")


def test_stray_untracked_rollback_fails_and_workspace_inside_repo_is_refused(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {"a.py": "import os\n"})
    service = GitRepairer(str(tmp_path / "workspace"))
    plan = _plan("a.py")
    execution = service.prepare(plan, str(repo))
    (Path(execution.worktree_path) / "untracked.bin").write_bytes(b"review me")
    record = service.rollback(plan, execution, "stray_file")
    assert record.success is False
    assert record.diff_empty is False
    (Path(execution.worktree_path) / "untracked.bin").unlink()
    service.cleanup(execution)
    inside = GitRepairer(str(repo / "workspace"))
    with pytest.raises(WorktreeError, match="outside"):
        inside.prepare(plan, str(repo))


def test_two_planned_files_and_noop_fix(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo", {"a.py": "import os\n", "folder with spaces/b.py": "import sys\n"})
    service = GitRepairer(str(tmp_path / "workspace"))
    plan = _plan("a.py", "folder with spaces/b.py")
    execution = service.prepare(plan, str(repo))
    assert service.apply(plan, execution, 1) == ["a.py", "folder with spaces/b.py"]
    service.cleanup(execution)

    clean_repo = _repo(tmp_path / "clean", {"a.py": "value = 42\n"})
    clean_service = GitRepairer(str(tmp_path / "workspace-clean"))
    clean_plan = _plan("a.py", plan_id="plan-clean")
    clean_execution = clean_service.prepare(clean_plan, str(clean_repo))
    assert clean_service.apply(clean_plan, clean_execution, 1) == []
    clean_service.cleanup(clean_execution)
