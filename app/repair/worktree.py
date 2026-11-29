"""Git worktree lifecycle with ownership checks and conservative rollback."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from app.schemas import RepoStateSnapshot, RollbackRecord


class WorktreeError(RuntimeError):
    """A worktree operation failed or could not be proven safe."""


@dataclass(frozen=True)
class WorktreeHandle:
    repository: Path
    path: Path
    branch: str
    run_id: str
    base_commit: str


def _git(repo: Path, *args: str, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), *args],
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorktreeError(f"Git command failed: {exc}") from exc
    if result.returncode:
        raise WorktreeError((result.stderr or result.stdout).strip() or f"git {args[0]} failed")
    return result


def create_worktree(repo_path: str | os.PathLike[str], worktree_path: str | os.PathLike[str], run_id: str | None = None) -> WorktreeHandle:
    """Create a new uniquely named branch in a separate worktree at HEAD.

    Existing destination paths are never overwritten. The source checkout,
    including its staged and unstaged changes, is never modified.
    """
    repo = Path(repo_path).expanduser().resolve(strict=True)
    target = Path(worktree_path).expanduser().resolve(strict=False)
    if not repo.is_dir():
        raise WorktreeError(f"Repository path is not a directory: {repo}")
    root = Path(_git(repo, "rev-parse", "--show-toplevel").stdout.strip()).resolve()
    if target.exists():
        raise WorktreeError(f"Worktree destination already exists: {target}")
    if root in target.parents or target in root.parents:
        raise WorktreeError("Worktree must be a separate sibling location, not inside or above the source repository")
    rid = re.sub(r"[^A-Za-z0-9_-]", "-", run_id or uuid.uuid4().hex[:12]).strip("-")[:40]
    if not rid:
        raise WorktreeError("run_id must contain at least one safe character")
    branch = f"jarvis/{rid}"
    target.parent.mkdir(parents=True, exist_ok=True)
    base_commit = _git(root, "rev-parse", "HEAD").stdout.strip()
    _git(root, "worktree", "add", "-b", branch, str(target), base_commit, timeout=60)
    return WorktreeHandle(repository=root, path=target, branch=branch, run_id=rid, base_commit=base_commit)


def _digest(path: Path) -> str | None:
    if not path.exists():
        return None
    if not path.is_file():
        raise WorktreeError(f"Cannot safely track non-file repair target: {path}")
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def rollback_worktree(handle: WorktreeHandle, changed_files: dict[str, str | None] | None = None) -> None:
    """Undo only listed files whose current bytes still match agent output.

    ``changed_files`` maps repository-relative paths to SHA-256 digests after
    the agent edit, or ``None`` when the agent created a new file. If omitted,
    rollback is allowed only when the entire worktree is pristine. Unrecognized
    edits cause a refusal; there is no ``git clean -fd`` or forced deletion.
    """
    root = handle.path.resolve(strict=True)
    if not root.is_dir() or Path(_git(root, "rev-parse", "--show-toplevel").stdout.strip()).resolve() != root:
        raise WorktreeError("Worktree handle does not identify its recorded worktree")
    if handle.branch != f"jarvis/{handle.run_id}" or not re.fullmatch(r"[A-Za-z0-9_-]{1,40}", handle.run_id):
        raise WorktreeError("Worktree handle does not identify a JARVIS-owned branch")
    current_branch = _git(root, "branch", "--show-current").stdout.strip()
    if current_branch != handle.branch:
        raise WorktreeError("Worktree branch differs from the recorded ArchiGuard branch")
    if _git(root, "rev-parse", "HEAD").stdout.strip() != handle.base_commit:
        raise WorktreeError("Worktree contains a commit after creation; refusing to delete it")
    repo_root = Path(_git(handle.repository, "rev-parse", "--show-toplevel").stdout.strip()).resolve()
    if repo_root != handle.repository.resolve():
        raise WorktreeError("Recorded repository path is not its Git root")
    worktree_entries = _git(repo_root, "worktree", "list", "--porcelain").stdout.strip().split("\n\n")
    paired = False
    for entry in worktree_entries:
        lines = entry.splitlines()
        path_line = next((line[9:] for line in lines if line.startswith("worktree ")), None)
        branch_line = next((line for line in lines if line.startswith("branch ")), None)
        if path_line and Path(path_line).resolve() == root and branch_line == f"branch refs/heads/{handle.branch}":
            paired = True
            break
    if not paired:
        raise WorktreeError("Recorded worktree and branch are not paired in this repository")
    if changed_files is None:
        status = _git(root, "status", "--porcelain", "--untracked-files=all").stdout.strip()
        if status:
            raise WorktreeError("Worktree contains changes without an ownership manifest; refusing rollback")
    else:
        for rel, expected_digest in changed_files.items():
            relative = Path(rel)
            if relative.is_absolute() or ".." in relative.parts or not rel:
                raise WorktreeError(f"Unsafe rollback path: {rel!r}")
            destination = (root / relative).resolve(strict=False)
            if root not in destination.parents and destination != root:
                raise WorktreeError(f"Rollback path escapes worktree: {rel!r}")
            actual = _digest(destination)
            if actual != expected_digest:
                raise WorktreeError(f"File changed after repair; refusing to discard edits: {rel}")
            try:
                _git(root, "ls-files", "--error-unmatch", "--", rel)
                tracked = True
            except WorktreeError:
                tracked = False
            if tracked:
                _git(root, "checkout", "HEAD", "--", rel)
            elif actual is not None:
                destination.unlink()
        remaining = _git(root, "status", "--porcelain", "--untracked-files=all").stdout.strip()
        if remaining:
            raise WorktreeError("Rollback left unrecognized changes; worktree preserved for review")

    # Remove only our branch/worktree after confirming no user content remains.
    removal_error = None
    for attempt in range(5):
        try:
            _git(handle.repository, "worktree", "remove", str(root), timeout=60)
            removal_error = None
            break
        except WorktreeError as exc:
            removal_error = exc
            if attempt < 4:
                time.sleep(0.5)
    if removal_error is not None:
        raise WorktreeError("Could not remove owned worktree after five attempts") from removal_error
    _git(handle.repository, "branch", "-D", handle.branch)


def capture_repo_state(path: str | os.PathLike[str]) -> RepoStateSnapshot:
    """Capture repository HEAD and exact porcelain status bytes as a digest."""
    root = Path(path).expanduser().resolve(strict=True)
    head = _git(root, "rev-parse", "HEAD").stdout.strip()
    result = subprocess.run(
        ["git", "-C", str(root), "status", "--porcelain=v1", "-z", "--untracked-files=all"],
        capture_output=True, check=False, shell=False, timeout=30,
    )
    if result.returncode:
        raise WorktreeError("Could not capture repository status")
    return RepoStateSnapshot(head_sha=head, status_sha256=hashlib.sha256(result.stdout).hexdigest(), captured_at=datetime.now(UTC))


def rollback_with_evidence(handle: WorktreeHandle, *, plan_id: str | None = None, trigger: str = "rollback", changed_files: dict[str, str | None] | None = None) -> RollbackRecord:
    """Rollback owned changes and report whether the user checkout stayed intact."""
    before = capture_repo_state(handle.repository)
    names = sorted((changed_files or {}).keys())
    try:
        rollback_worktree(handle, changed_files)
        diff_empty = not handle.path.exists()
    except (WorktreeError, OSError):
        diff_empty = False
    after = capture_repo_state(handle.repository)
    unchanged = before.head_sha == after.head_sha and before.status_sha256 == after.status_sha256
    success = diff_empty and unchanged
    proof = "worktree removed and source repository state unchanged" if success else "worktree needs attention; rollback proof incomplete"
    return RollbackRecord(
        plan_id=plan_id or handle.run_id, trigger=trigger, changed_files=names, proof=proof,
        success=success, finished_at=datetime.now(UTC), diff_empty=diff_empty,
        user_tree_unchanged=unchanged,
    )
