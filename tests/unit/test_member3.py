"""Focused tests for Member 3 planning, repair, rollback, and verification."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import time
from enum import Enum
from pathlib import Path

import pytest

from app.planning.planner import build_plan, build_repair_plans
from app.repair.patcher import PatchError, apply_patch
from app.repair.worktree import (
    WorktreeError,
    create_worktree,
    rollback_with_evidence,
    rollback_worktree,
)
from app.verification.test_verifier import run_verification, to_verification_results


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, check=True
    )
    return result.stdout.strip()


def _git_diff(repo: Path) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), "diff"], capture_output=True, text=True, check=True
    )
    return result.stdout


def _repo(path: Path) -> Path:
    path.mkdir()
    _git(path, "init", "-b", "main")
    _git(path, "config", "user.email", "tests@example.invalid")
    _git(path, "config", "user.name", "ArchiGuard Test")
    (path / "app.py").write_text('print("old")\n', encoding="utf-8")
    (path / "notes.txt").write_text("baseline\n", encoding="utf-8")
    _git(path, "add", ".")
    _git(path, "commit", "-m", "initial")
    return path


def _diff() -> str:
    return (
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1 +1 @@\n"
        '-print("old")\n'
        '+print("fixed")\n'
    )


def test_planner_orders_findings_and_skips_unproven_items() -> None:
    plan = build_plan(
        [
            {"id": "low", "severity": "low", "path": "a.py", "evidence": "line 2", "recommendation": "remove unused value"},
            {"id": "high", "severity": "high", "path": "b.py", "evidence": "line 8", "recommendation": "escape input"},
            {"id": "unknown", "severity": "critical", "path": "c.py", "recommendation": "change it"},
        ]
    )
    assert [step.finding_id for step in plan.steps] == ["unknown", "high", "low"]
    assert plan.steps[0].actionable is False
    assert plan.skipped[0][0] == "unknown"
    assert plan.requires_approval is True


def test_planner_respects_block_policy() -> None:
    plan = build_plan([{"id": "f1", "evidence": "proof", "path": "a.py", "fix": "fix"}], {"decision": "BLOCK"})
    assert plan.steps == ()
    assert "blocked" in plan.skipped[0][1].lower()


def test_patch_requires_explicit_approval(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "approval")
    with pytest.raises(PatchError, match="approval"):
        apply_patch(handle.path, _diff())
    rollback_worktree(handle)


def test_patch_and_rollback_preserve_source_checkout(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    (repo / "notes.txt").write_text("user's uncommitted edit\n", encoding="utf-8")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "repair")
    result = apply_patch(handle.path, _diff(), approved=True)
    assert (handle.path / "app.py").read_text(encoding="utf-8") == 'print("fixed")\n'
    assert result.changed_files["app.py"]
    rollback_worktree(handle, result.changed_files)
    assert not handle.path.exists()
    assert (repo / "notes.txt").read_text(encoding="utf-8") == "user's uncommitted edit\n"
    assert _git(repo, "branch", "--list", "jarvis/repair") == ""


def test_patch_rejects_path_traversal_and_secrets(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "unsafe")
    for name in ("../outside", ".env"):
        unsafe = f"--- a/{name}\n+++ b/{name}\n@@ -1 +1 @@\n-old\n+new\n"
        with pytest.raises(PatchError):
            apply_patch(handle.path, unsafe, approved=True)
    rollback_worktree(handle)


def test_rollback_refuses_changes_after_patch(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "concurrent")
    result = apply_patch(handle.path, _diff(), approved=True)
    (handle.path / "app.py").write_text("a later user edit\n", encoding="utf-8")
    with pytest.raises(WorktreeError, match="refusing to discard"):
        rollback_worktree(handle, result.changed_files)


def test_verifier_runs_real_pytest_and_ruff(tmp_path: Path) -> None:
    (tmp_path / "test_smoke.py").write_text(
        "def test_addition():\n    assert 1 + 1 == 2\n", encoding="utf-8"
    )
    result = run_verification(tmp_path, timeout_seconds=30)
    assert result.passed, result.checks
    assert {check.name for check in result.checks} == {"pytest", "ruff"}


class _PolicyVerdict(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"


class _Severity(str, Enum):
    LOW = "low"
    HIGH = "high"


def _finding(identifier: str = "f1", severity: object = "low") -> dict[str, object]:
    return {
        "id": identifier,
        "severity": severity,
        "path": "app.py",
        "evidence": "line 1 evidence",
        "recommendation": "apply the specific fix",
    }


def _metadata_diff(metadata: str, paths: str = "a/old.txt b/new.txt") -> str:
    return f"diff --git {paths}\n{metadata}\n"


def test_planner_fails_closed_for_block_unknown_and_missing_verdicts() -> None:
    finding = [_finding()]
    blocked_cases = [
        {"verdict": _PolicyVerdict.BLOCK},
        type("Policy", (), {"verdict": _PolicyVerdict.BLOCK})(),
        {"verdict": "garbage"},
        {"other": "ALLOW"},
        None,
    ]
    for decision in blocked_cases[:-1]:
        assert build_plan(finding, decision).steps == ()
    assert build_plan(finding, None).actionable_steps
    assert build_plan(finding, {"verdict": _PolicyVerdict.ALLOW}).actionable_steps
    assert build_plan(finding, {"verdict": "need_approval"}).actionable_steps


def test_planner_orders_enum_severity_and_reads_object_verdict() -> None:
    findings = [_finding("low", _Severity.LOW), _finding("high", _Severity.HIGH)]
    plan = build_plan(findings, type("Policy", (), {"decision": _PolicyVerdict.ALLOW})())
    assert [step.finding_id for step in plan.steps] == ["high", "low"]


def test_patch_rejects_hidden_multifile_rename_to_env(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "hidden-rename")
    diff = (
        "diff --git a/notes.txt b/notes.txt\n"
        "similarity index 100%\n"
        "rename from notes.txt\n"
        "rename to .env\n"
        "diff --git a/app.py b/app.py\n"
        "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n"
        '-print("old")\n+print("new")\n'
    )
    with pytest.raises(PatchError):
        apply_patch(handle.path, diff, approved=True)
    assert not (handle.path / ".env").exists()
    assert (handle.path / "app.py").read_text(encoding="utf-8") == 'print("old")\n'
    rollback_worktree(handle)


@pytest.mark.parametrize(
    "diff",
    [
        _metadata_diff("rename from old.txt\nrename to new.txt\nsimilarity index 100%"),
        _metadata_diff("copy from old.txt\ncopy to new.txt\nsimilarity index 100%"),
        "diff --git a/notes.txt b/.env\nsimilarity index 100%\ncopy from notes.txt\ncopy to .env\n",
        _metadata_diff("old mode 100644\nnew mode 100755", "a/app.py b/app.py"),
        "diff --git a/link b/link\nnew file mode 120000\n--- /dev/null\n+++ b/link\n@@ -0,0 +1 @@\n+target\n",
        "diff --git a/blob b/blob\nGIT binary patch\nliteral 1\nx\n",
    ],
)
def test_patch_rejects_rename_copy_mode_symlink_and_binary(tmp_path: Path, diff: str) -> None:
    repo = _repo(tmp_path / "repo")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "metadata")
    with pytest.raises(PatchError):
        apply_patch(handle.path, diff, approved=True)
    rollback_worktree(handle)


@pytest.mark.parametrize("protected", [".ENV", ".env.staging", ".GIT/x", "sub/id_rsa", "sub/cert.PEM", "sub/private.KEY"])
def test_patch_rejects_case_insensitive_protected_path_segments(tmp_path: Path, protected: str) -> None:
    repo = _repo(tmp_path / "repo")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "protected")
    diff = f"--- a/{protected}\n+++ b/{protected}\n@@ -1 +1 @@\n-old\n+new\n"
    with pytest.raises(PatchError, match="protected"):
        apply_patch(handle.path, diff, approved=True)
    rollback_worktree(handle)


def test_patch_allows_modify_create_delete_and_crlf_path_with_spaces(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    (repo / "remove.txt").write_text("remove me\n", encoding="utf-8")
    (repo / "space name.txt").write_bytes(b"old\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "more fixtures")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "regular-files")
    owned: dict[str, str | None] = {}

    modified = apply_patch(handle.path, _diff(), approved=True)
    owned.update(modified.changed_files)
    created = apply_patch(
        handle.path,
        "diff --git a/new.txt b/new.txt\nnew file mode 100644\n--- /dev/null\n+++ b/new.txt\n@@ -0,0 +1 @@\n+created\n",
        approved=True,
    )
    owned.update(created.changed_files)
    deleted = apply_patch(
        handle.path,
        "diff --git a/remove.txt b/remove.txt\ndeleted file mode 100644\n--- a/remove.txt\n+++ /dev/null\n@@ -1 +0,0 @@\n-remove me\n",
        approved=True,
    )
    owned.update(deleted.changed_files)
    spaced = apply_patch(
        handle.path,
        'diff --git "a/space name.txt" "b/space name.txt"\r\n'
        '--- "a/space name.txt"\r\n+++ "b/space name.txt"\r\n'
        '@@ -1 +1 @@\r\n-old\r\n+new\r\n',
        approved=True,
    )
    owned.update(spaced.changed_files)

    assert (handle.path / "app.py").read_text(encoding="utf-8") == 'print("fixed")\n'
    assert (handle.path / "new.txt").read_text(encoding="utf-8") == "created\n"
    assert not (handle.path / "remove.txt").exists()
    assert (handle.path / "space name.txt").read_bytes() == b"new\r\n"
    rollback_worktree(handle, owned)


def test_patch_accepts_real_git_diff_for_directory_and_file_with_spaces(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    spaced_file = repo / "my dir" / "my file.py"
    spaced_file.parent.mkdir()
    spaced_file.write_text("value = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add spaced path")
    spaced_file.write_text("value = 2\n", encoding="utf-8")
    real_diff = _git_diff(repo)
    header = next(line for line in real_diff.splitlines() if line.startswith("diff --git "))
    print(f"REAL_GIT_SPACE_HEADER={header}")
    assert "my dir/my file.py" in header

    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "real-space-diff")
    result = apply_patch(handle.path, real_diff, approved=True)
    assert (handle.path / "my dir" / "my file.py").read_text(encoding="utf-8") == "value = 2\n"
    assert "my dir/my file.py" in result.changed_files
    rollback_worktree(handle, result.changed_files)


def test_real_git_diff_for_spaced_protected_env_is_rejected(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    env_file = repo / "my dir" / ".env"
    env_file.parent.mkdir()
    env_file.write_text("FAKE_TEST_VALUE=before\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add protected fixture")
    env_file.write_text("FAKE_TEST_VALUE=after\n", encoding="utf-8")
    real_diff = _git_diff(repo)
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "real-env-diff")

    with pytest.raises(PatchError, match="protected"):
        apply_patch(handle.path, real_diff, approved=True)
    assert (handle.path / "my dir" / ".env").read_text(encoding="utf-8") == "FAKE_TEST_VALUE=before\n"
    rollback_worktree(handle)


def test_patch_rejects_disguised_header_and_spaced_traversal(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "malformed-headers")
    disguised = "diff --git a/x y b/z w\n--- a/x y\n+++ b/z w\n@@ -1 +1 @@\n-old\n+new\n"
    traversal = (
        "diff --git a/my dir/../outside.py b/my dir/../outside.py\n"
        "--- a/my dir/../outside.py\n+++ b/my dir/../outside.py\n"
        "@@ -1 +1 @@\n-old\n+new\n"
    )
    with pytest.raises(PatchError, match="Malformed or unsupported diff --git header"):
        apply_patch(handle.path, disguised, approved=True)
    with pytest.raises(PatchError, match="escapes"):
        apply_patch(handle.path, traversal, approved=True)
    rollback_worktree(handle)


def test_real_git_diff_with_octal_quoted_non_ascii_path_is_rejected(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    unicode_file = repo / "café.py"
    unicode_file.write_text("value = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add unicode path")
    unicode_file.write_text("value = 2\n", encoding="utf-8")
    real_diff = _git_diff(repo)
    header = next(line for line in real_diff.splitlines() if line.startswith("diff --git "))
    print(f"REAL_GIT_OCTAL_HEADER={header}")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "unicode-diff")

    with pytest.raises(PatchError, match="octal escapes"):
        apply_patch(handle.path, real_diff, approved=True)
    assert (handle.path / "café.py").read_text(encoding="utf-8") == "value = 1\n"
    rollback_worktree(handle)


def test_verifier_does_not_inherit_unapproved_environment(tmp_path: Path) -> None:
    secret_name = "JARVIS_TEST_SECRET_NOT_FOR_CHILD"
    os.environ[secret_name] = "not-for-child"
    try:
        (tmp_path / "test_environment.py").write_text(
            f"import os\ndef test_secret_is_absent():\n    assert {secret_name!r} not in os.environ\n",
            encoding="utf-8",
        )
        result = run_verification(tmp_path, include_ruff=False, timeout_seconds=15)
        assert result.checks[0].status == "passed", result.checks[0]
    finally:
        os.environ.pop(secret_name, None)


def _pid_is_running(pid: int) -> bool:
    if os.name == "nt":
        import ctypes

        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
        if handle:
            ctypes.windll.kernel32.CloseHandle(handle)
            return True
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    stat_path = Path(f"/proc/{pid}/stat")
    if stat_path.exists():
        return stat_path.read_text(encoding="utf-8").split(") ", 1)[-1][:1] != "Z"
    return True


def _kill_test_pid(pid: int) -> None:
    if os.name == "nt":
        subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], check=False, capture_output=True, shell=False)
    else:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def test_verifier_timeout_kills_spawned_child_process(tmp_path: Path) -> None:
    pid_path = tmp_path / "child.pid"
    script = (
        "import pathlib, signal, subprocess, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'])\n"
        f"pathlib.Path({json.dumps(str(pid_path))}).write_text(str(child.pid))\n"
        "time.sleep(30)\n"
    )
    (tmp_path / "test_timeout.py").write_text(
        f"def test_sleeps():\n    exec({script!r})\n", encoding="utf-8"
    )
    result = run_verification(tmp_path, timeout_seconds=8, include_ruff=False)
    assert result.checks[0].status == "timed_out", result.checks[0]
    pid_deadline = time.monotonic() + 20
    while not pid_path.exists() and time.monotonic() < pid_deadline:
        time.sleep(0.1)
    assert pid_path.exists(), "timed-out test did not start its child before its deadline"
    child_pid = int(pid_path.read_text(encoding="utf-8"))
    try:
        deadline = time.monotonic() + 20
        while _pid_is_running(child_pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not _pid_is_running(child_pid), f"child process {child_pid} is still running"
    finally:
        if _pid_is_running(child_pid):
            _kill_test_pid(child_pid)


def test_verifier_stops_before_start_and_mid_run(tmp_path: Path) -> None:
    (tmp_path / "test_sleep.py").write_text(
        "import time\ndef test_sleep():\n    time.sleep(30)\n", encoding="utf-8"
    )
    before_start = run_verification(tmp_path, timeout_seconds=10, include_ruff=False, should_stop=lambda: True)
    assert before_start.checks[0].status == "stopped"
    start = time.monotonic()
    mid_run = run_verification(
        tmp_path,
        timeout_seconds=15,
        include_ruff=False,
        should_stop=lambda: time.monotonic() - start >= 0.4,
    )
    assert mid_run.checks[0].status == "stopped"
    deadline = time.monotonic() + 20
    while mid_run.checks[0].status != "stopped" and time.monotonic() < deadline:
        time.sleep(0.1)
    assert mid_run.checks[0].status == "stopped"


@pytest.mark.parametrize("status", ["passed", "failed", "timed_out", "stopped", "unavailable"])
def test_shared_verification_mapping(status: str) -> None:
    from app.verification.test_verifier import CheckResult
    from app.verification.test_verifier import VerificationResult as InternalResult
    mapped = to_verification_results(InternalResult((CheckResult(status, status, ("cmd",), 0 if status == "passed" else None, 0.1),)), "plan-1", 1)
    assert len(mapped) == 1
    assert mapped[0].status.value == status.upper()


def test_build_shared_repair_plans_groups_and_skips() -> None:
    from app.schemas import (
        Finding,
        FindingSource,
        FindingStatus,
        FixApplicability,
        Severity,
    )
    def item(fid: str, file: str, *, status=FindingStatus.CONFIRMED, source=FindingSource.TOOL, fix=FixApplicability.SAFE):
        return Finding(id=fid, tool="ruff", rule_id="F401", file=file, line=1, severity=Severity.LOW,
                       message="unused import", evidence="safe evidence", status=status, source=source,
                       fix_applicability=fix)
    result = build_repair_plans([item("f1", "one.py"), item("f2", "two.py"), item("f3", "pkg/a.py"),
                                 item("f4", "pkg/b.py"), item("f5", "pkg/c.py"),
                                 item("f6", "skip.py", status=FindingStatus.POTENTIAL)])
    assert len(result.plans) == 2
    assert sorted(len(plan.files) for plan in result.plans) == [2, 3]
    assert result.skipped == [("f6", "finding is not confirmed")]


def test_rollback_with_evidence_detects_stray_untracked_file(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    handle = create_worktree(repo, tmp_path / "worktrees" / "run", "evidence")
    (handle.path / "stray.txt").write_text("stray", encoding="utf-8")
    record = rollback_with_evidence(handle, plan_id="plan-evidence")
    assert not record.success
    assert not record.diff_empty


def test_ruff_baseline_allows_existing_findings_but_rejects_new_ones(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    (repo / "test_smoke.py").write_text(
        "def test_smoke():\n    assert True\n", encoding="utf-8"
    )
    (repo / "a.py").write_text("import math\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "add Ruff baseline")
    from app.verification.test_verifier import collect_ruff_fingerprints

    baseline = collect_ruff_fingerprints(repo)
    assert baseline["a.py:F401"] == 1
    empty_baseline = run_verification(repo, timeout_seconds=15, baseline_ruff=set())
    assert next(check for check in empty_baseline.checks if check.name == "ruff").status == "failed"
    (repo / "clean_module.py").write_text("answer = 42\n", encoding="utf-8")
    result = run_verification(repo, timeout_seconds=15, baseline_ruff=baseline)
    assert result.passed, result.checks

    legacy_set_result = run_verification(repo, timeout_seconds=15, baseline_ruff=set(baseline))
    assert legacy_set_result.passed, legacy_set_result.checks

    (repo / "a.py").write_text("import math\nimport json\n", encoding="utf-8")
    duplicate_result = run_verification(repo, timeout_seconds=15, baseline_ruff=baseline)
    duplicate_ruff = next(check for check in duplicate_result.checks if check.name == "ruff")
    assert duplicate_ruff.status == "failed"
    assert "a.py:F401" in (duplicate_ruff.reason or "")
    assert "baseline 1, current 2" in (duplicate_ruff.reason or "")

    (repo / "a.py").write_text("import math\n", encoding="utf-8")
    equal_result = run_verification(repo, timeout_seconds=15, baseline_ruff=baseline)
    assert equal_result.passed, equal_result.checks

    (repo / "a.py").write_text("answer = 42\n", encoding="utf-8")
    fewer_result = run_verification(repo, timeout_seconds=15, baseline_ruff=baseline)
    assert fewer_result.passed, fewer_result.checks

    (repo / "b.py").write_text("import json\n", encoding="utf-8")
    (repo / "a.py").write_text("import math\n", encoding="utf-8")
    result = run_verification(repo, timeout_seconds=15, baseline_ruff=baseline)
    ruff_result = next(check for check in result.checks if check.name == "ruff")
    assert ruff_result.status == "failed"
    assert "b.py:F401" in (ruff_result.reason or "")


def test_ruff_invalid_json_never_passes(tmp_path: Path) -> None:
    from app.verification.test_verifier import _parse_ruff_fingerprints

    with pytest.raises(ValueError, match="invalid JSON"):
        _parse_ruff_fingerprints(tmp_path, "not json")

