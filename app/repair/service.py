"""Rule-based Ruff repairs isolated in owned Git worktrees."""
from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter
from dataclasses import replace
from pathlib import Path, PurePosixPath

from app.repair.patcher import PatchError
from app.repair.worktree import (
    WorktreeError,
    WorktreeHandle,
    capture_repo_state,
    create_worktree,
    rollback_with_evidence,
    rollback_worktree,
)
from app.safety.protected import is_protected
from app.schemas import (
    CheckStatus,
    PlanExecutionRecord,
    PlanStatus,
    RepairPlan,
    RepairStrategy,
    RollbackRecord,
    VerificationResult,
    is_safe_rel_path,
)
from app.verification.test_verifier import (
    _child_environment,
    collect_ruff_fingerprints,
    run_verification,
    to_verification_results,
)


class UnsupportedRecipeError(ValueError):
    """The repair plan does not describe a supported safe Ruff fix."""


class CleanupError(RuntimeError):
    """An owned worktree could not be removed after bounded retries."""


class GitRepairer:
    """Apply safe Ruff fixes in worktrees and retain patches outside the repo."""

    def __init__(self, workspace: str, *, test_timeout_s: int = 120, root_name: str = "wt") -> None:
        if not isinstance(workspace, str) or not workspace.strip():
            raise ValueError("workspace must be a non-empty path")
        if not isinstance(test_timeout_s, int) or not 1 <= test_timeout_s <= 1800:
            raise ValueError("test_timeout_s must be between 1 and 1800")
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", root_name):
            raise ValueError("root_name must contain only letters, digits, underscore, or hyphen")
        self.workspace = Path(workspace).expanduser().resolve(strict=False)
        self.worktree_root = self.workspace / root_name
        self.test_timeout_s = test_timeout_s
        self._handles: dict[str, WorktreeHandle] = {}
        self._baselines: dict[str, Counter[str]] = {}
        self._changed_digests: dict[str, dict[str, str | None]] = {}
        self._plans: dict[str, RepairPlan] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _git(root: Path, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[bytes]:
        try:
            result = subprocess.run(
                ["git", "-C", str(root), *args],
                capture_output=True,
                timeout=timeout,
                check=False,
                shell=False,
                env=_child_environment(),
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise WorktreeError("Git command failed") from exc
        if result.returncode:
            raise WorktreeError("Git command failed")
        return result

    @staticmethod
    def _repo_root(repo_path: str) -> Path:
        try:
            repo = Path(repo_path).expanduser().resolve(strict=True)
            if not repo.is_dir():
                return repo
            root = GitRepairer._git(repo, "rev-parse", "--show-toplevel").stdout.decode("utf-8").strip()
            return Path(root).resolve(strict=True)
        except (OSError, UnicodeError, WorktreeError):
            raise WorktreeError("Repository is not an accessible Git work tree") from None

    def _refuse_workspace_in_repo(self, repo_root: Path) -> None:
        try:
            if os.path.commonpath((os.path.normcase(str(repo_root)), os.path.normcase(str(self.workspace)))) == os.path.normcase(str(repo_root)):
                raise WorktreeError("Repair workspace must be outside the scanned repository")
        except ValueError:
            return

    def is_dirty(self, repo_path: str) -> bool:
        """Fail closed when Git reports changes or cannot inspect the repo."""
        try:
            repo = Path(repo_path).expanduser().resolve(strict=True)
            result = subprocess.run(
                ["git", "-C", str(repo), "status", "--porcelain=v1", "--untracked-files=all"],
                capture_output=True,
                timeout=10,
                check=False,
                shell=False,
                env=_child_environment(),
            )
        except (OSError, subprocess.TimeoutExpired):
            return True
        return result.returncode != 0 or bool(result.stdout) or bool(result.stderr)

    def prepare(self, plan: RepairPlan, repo_path: str) -> PlanExecutionRecord:
        repo_root = self._repo_root(repo_path)
        self._refuse_workspace_in_repo(repo_root)
        before = capture_repo_state(repo_root)
        suffix = uuid.uuid4().hex[:6]
        run_id = f"{plan.id}-{suffix}"
        target = self.worktree_root / run_id
        self.worktree_root.mkdir(parents=True, exist_ok=True)
        handle = create_worktree(repo_root, target, run_id)
        try:
            baseline = collect_ruff_fingerprints(handle.path)
            record = PlanExecutionRecord(
                plan_id=plan.id,
                worktree_path=str(handle.path),
                base_commit=handle.base_commit,
                branch=handle.branch,
                status=PlanStatus.PENDING,
                repo_before=before,
            )
        except (OSError, RuntimeError, ValueError):
            rollback_worktree(handle)
            raise
        key = str(handle.path.resolve())
        with self._lock:
            self._handles[key] = handle
            self._baselines[key] = baseline
            self._changed_digests[key] = {}
            self._plans[key] = plan
        return record

    def _owned(self, execution: PlanExecutionRecord) -> tuple[str, WorktreeHandle]:
        path = str(Path(execution.worktree_path).expanduser().resolve(strict=False))
        try:
            Path(path).relative_to(self.worktree_root.resolve(strict=False))
        except ValueError:
            raise WorktreeError("Worktree is outside the owned workspace") from None
        with self._lock:
            handle = self._handles.get(path)
        if handle is None or execution.branch != handle.branch or not handle.branch.startswith("jarvis/"):
            raise WorktreeError("Worktree ownership could not be confirmed")
        return path, handle

    @staticmethod
    def _check_plan_paths(plan: RepairPlan) -> list[str]:
        files = sorted(set(plan.files))
        for rel in files:
            if not is_safe_rel_path(rel) or is_protected(rel):
                raise PatchError("Repair plan contains an unsafe or protected file")
        return files

    @staticmethod
    def _status_paths(root: Path) -> list[str]:
        result = GitRepairer._git(root, "status", "--porcelain=v1", "-z", "--untracked-files=all")
        paths: set[str] = set()
        records = result.stdout.split(b"\x00")
        index = 0
        while index < len(records):
            item = records[index]
            index += 1
            if not item:
                continue
            if len(item) < 4 or item[2:3] != b" ":
                raise PatchError("Git returned invalid worktree status")
            status = item[:2].decode("ascii", errors="replace")
            rel = os.fsdecode(item[3:]).replace("\\", "/")
            paths.add(rel)
            if "R" in status or "C" in status:
                if index >= len(records) or not records[index]:
                    raise PatchError("Git returned an incomplete rename status")
                paths.add(os.fsdecode(records[index]).replace("\\", "/"))
                index += 1
        return sorted(paths)

    @staticmethod
    def _sha256(path: Path) -> str | None:
        if not path.exists():
            return None
        if not path.is_file():
            raise PatchError("Ruff changed a non-file path")
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    def apply(self, plan: RepairPlan, execution: PlanExecutionRecord, attempt: int) -> list[str]:
        if plan.strategy is not RepairStrategy.RULE_BASED or not plan.recipe_id or not plan.recipe_id.startswith("ruff-fix-"):
            raise UnsupportedRecipeError("Only RULE_BASED ruff-fix recipes are supported")
        rule = plan.recipe_id.removeprefix("ruff-fix-")
        if not re.fullmatch(r"[A-Z][A-Z0-9]{1,7}", rule):
            raise UnsupportedRecipeError("Ruff recipe code is malformed")
        files = self._check_plan_paths(plan)
        key, _handle = self._owned(execution)
        root = Path(key)
        command = [sys.executable, "-m", "ruff", "check", "--isolated", "--no-cache", "--select", rule, "--fix", "--", *files]
        try:
            result = subprocess.run(
                command,
                cwd=root,
                capture_output=True,
                timeout=self.test_timeout_s,
                check=False,
                shell=False,
                env=_child_environment(),
            )
        except subprocess.TimeoutExpired as exc:
            raise PatchError("Ruff fix exceeded its timeout") from exc
        except OSError as exc:
            raise PatchError("Ruff fix could not be started") from exc
        if result.returncode not in {0, 1}:
            raise PatchError(f"Ruff fix failed with exit code {result.returncode}")
        changed = self._status_paths(root)
        planned = set(files)
        unexpected = [rel for rel in changed if rel not in planned or is_protected(rel) or not is_safe_rel_path(rel)]
        digest_paths = [rel for rel in changed if rel in planned and is_safe_rel_path(rel) and not is_protected(rel)]
        digests = {rel: self._sha256(root / PurePosixPath(rel)) for rel in digest_paths}
        with self._lock:
            self._changed_digests[key] = digests
            self._plans[key] = plan
        if unexpected:
            raise PatchError("Ruff changed paths outside the safe plan")
        return changed

    def test(self, plan: RepairPlan, execution: PlanExecutionRecord, attempt: int, stop_event: threading.Event) -> VerificationResult:
        key, _handle = self._owned(execution)
        with self._lock:
            baseline = self._baselines.get(key)
        if baseline is None:
            raise WorktreeError("Ruff baseline is unavailable for this worktree")
        report = run_verification(
            key,
            timeout_seconds=self.test_timeout_s,
            should_stop=stop_event.is_set,
            baseline_ruff=baseline,
        )
        # Ruff exits 1 when findings exist even if they all match the saved
        # baseline; represent that accepted check with the schema's PASSED/0 pair.
        normalized_checks = tuple(
            replace(check, return_code=0) if check.status == "passed" else check
            for check in report.checks
        )
        report = replace(report, checks=normalized_checks)
        mapped = to_verification_results(report, plan.id, attempt)
        failures = [item for item in mapped if item.status is not CheckStatus.PASSED]
        if failures:
            return failures[0]
        pytest_result = next((item for item in mapped if item.command and "pytest" in " ".join(item.command)), None)
        if pytest_result is None:
            pytest_result = next((item for item in mapped if item.status is CheckStatus.UNAVAILABLE), None)
        if pytest_result is None:
            raise WorktreeError("Verification produced no pytest result")
        return pytest_result

    def rollback(self, plan: RepairPlan, execution: PlanExecutionRecord, trigger: str) -> RollbackRecord:
        key, handle = self._owned(execution)
        with self._lock:
            digests = dict(self._changed_digests.get(key, {}))
        record = rollback_with_evidence(handle, plan_id=plan.id, trigger=trigger, changed_files=digests)
        return record

    def export_patch(self, plan: RepairPlan, execution: PlanExecutionRecord):
        from app.schemas import PatchArtifact

        _key, handle = self._owned(execution)
        root = handle.path
        result = self._git(root, "diff", "--no-color", "--no-ext-diff", "HEAD")
        diff_bytes = result.stdout
        if not diff_bytes:
            return None
        try:
            diff_text = diff_bytes.decode("utf-8").replace("\r\n", "\n")
        except UnicodeDecodeError as exc:
            raise PatchError("Patch output is not UTF-8") from exc
        changed = self._git(root, "diff", "--name-only", "-z", "HEAD").stdout
        files = sorted({os.fsdecode(path).replace("\\", "/") for path in changed.split(b"\x00") if path})
        planned = set(plan.files)
        if any(path not in planned or is_protected(path) or not is_safe_rel_path(path) for path in files):
            raise PatchError("Patch contains changes outside the safe plan")
        numstat = self._git(root, "diff", "--numstat", "HEAD").stdout.decode("utf-8", errors="replace")
        added = removed = 0
        for line in numstat.splitlines():
            columns = line.split("\t", 2)
            if len(columns) != 3 or columns[0] == "-" or columns[1] == "-":
                raise PatchError("Binary patch statistics are unsupported")
            added += int(columns[0]); removed += int(columns[1])
        encoded = diff_text.encode("utf-8")
        patch_dir = self.workspace / "patches"
        patch_dir.mkdir(parents=True, exist_ok=True)
        target = patch_dir / f"{plan.id}.diff"
        target.write_bytes(encoded)
        digest = hashlib.sha256(encoded).hexdigest()
        return PatchArtifact(plan_id=plan.id, diff_path=str(target), diff_sha256=digest,
                             files_changed=files, lines_added=added, lines_removed=removed)

    def cleanup(self, execution: PlanExecutionRecord) -> None:
        key, handle = self._owned(execution)
        if not handle.path.exists():
            with self._lock:
                self._forget(key)
            return
        with self._lock:
            digests = dict(self._changed_digests.get(key, {}))
        last_error: Exception | None = None
        for attempt in range(5):
            try:
                rollback_worktree(handle, digests)
                with self._lock:
                    self._forget(key)
                return
            except (WorktreeError, OSError) as exc:
                last_error = exc
                if attempt < 4:
                    time.sleep(0.5)
        raise CleanupError("Could not clean up the owned repair worktree") from last_error

    def _forget(self, key: str) -> None:
        self._handles.pop(key, None)
        self._baselines.pop(key, None)
        self._changed_digests.pop(key, None)
        self._plans.pop(key, None)
