"""Apply explicit unified diffs with strict bounds and path validation."""

from __future__ import annotations

import hashlib
import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class PatchError(RuntimeError):
    """A proposed repair was unsafe, out of bounds, or did not apply cleanly."""


@dataclass(frozen=True)
class PatchResult:
    changed_files: dict[str, str | None]
    diff: str
    added_lines: int
    removed_lines: int


PROTECTED_PATH_RULES = (".env", ".env.*", "id_rsa", "id_ed25519", "*.pem", "*.key", ".git")
_MAX_PATCH_BYTES = 128_000
_MAX_FILES = 10
_MAX_LINE_CHANGES = 500
_REGULAR_FILE_MODES = {"100644", "100755"}


def _run_git(root: Path, *args: str, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args], input=input_text, text=True,
            capture_output=True, timeout=30, check=False, shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PatchError(f"Git could not validate/apply patch: {exc}") from exc
    if result.returncode:
        raise PatchError((result.stderr or result.stdout).strip() or "Patch operation failed")
    return result


def _decode_path(raw: str, *, strip_git_prefix: bool = True) -> str | None:
    """Decode a Git-quoted path and reject paths outside a worktree."""
    raw = raw.split("\t", 1)[0]
    if raw == "/dev/null":
        return None
    if raw.startswith('"'):
        # Git octal-quotes non-ASCII filenames; keep these unsupported rather than
        # risking a different decoded path during validation and application.
        if re.search(r"\\[0-7]{3}", raw):
            raise PatchError("Non-ASCII Git-quoted paths with octal escapes are unsupported")
        try:
            decoded = shlex.split(raw, posix=True)
        except ValueError as exc:
            raise PatchError(f"Malformed quoted diff path: {raw}") from exc
        if len(decoded) != 1:
            raise PatchError(f"Malformed diff path: {raw}")
        raw = decoded[0]
    if strip_git_prefix and raw.startswith(("a/", "b/")):
        raw = raw[2:]
    path = PurePosixPath(raw)
    if path.is_absolute() or ".." in path.parts or not path.parts or ":" in raw or "\\" in raw:
        raise PatchError(f"Patch path escapes the worktree: {raw}")
    return path.as_posix()


def _parse_paths(diff: str) -> list[str]:
    paths: list[str] = []
    unsupported: list[str] = []
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            rest = line[len("diff --git "):]
            if not rest.startswith('"'):
                n = (len(rest) - 5) // 2
                path = rest[2:2 + n]
                if n < 1 or rest != f"a/{path} b/{path}":
                    raise PatchError("Malformed or unsupported diff --git header")
                decoded = _decode_path(path, strip_git_prefix=False)
                if decoded is not None:
                    paths.append(decoded)
                continue
            # Git C-quotes non-ASCII names as octal escapes; reject rather than
            # let shlex reinterpret the bytes as a different pathname.
            if re.search(r"\\[0-7]{3}", rest):
                raise PatchError("Non-ASCII Git-quoted paths with octal escapes are unsupported")
            try:
                header = shlex.split(line, posix=True)
            except ValueError as exc:
                raise PatchError("Malformed diff --git header") from exc
            if len(header) != 4 or header[0:2] != ["diff", "--git"]:
                raise PatchError("Malformed diff --git header")
            for raw in header[2:]:
                path = _decode_path(raw)
                if path is not None:
                    paths.append(path)
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            prefix, raw = line.split(" ", 2)[1], line.split(" ", 2)[2]
            path = _decode_path(raw, strip_git_prefix=False)
            if path is not None:
                paths.append(path)
            unsupported.append(prefix)
        elif line.startswith("similarity index "):
            unsupported.append("similarity/rename metadata")
        elif line.startswith(("old mode ", "new mode ")):
            unsupported.append("mode changes")
        elif line.startswith(("new file mode ", "deleted file mode ")):
            mode = line.rsplit(" ", 1)[-1]
            if mode == "120000":
                unsupported.append("symlink mode 120000")
            elif mode not in _REGULAR_FILE_MODES:
                unsupported.append(f"non-regular file mode {mode}")
        elif line.startswith(("GIT binary patch", "Binary files ")):
            unsupported.append("binary patches")
        elif line.startswith(("--- ", "+++ ")):
            path = _decode_path(line[4:])
            if path is not None:
                paths.append(path)

    unique = list(dict.fromkeys(paths))
    if not unique:
        raise PatchError("No file changes found in unified diff")
    if len(unique) > _MAX_FILES:
        raise PatchError(f"Patch touches more than {_MAX_FILES} files")
    for rel in unique:
        for segment in PurePosixPath(rel).parts:
            name = segment.casefold()
            blocked = any(
                name == rule
                or (rule.endswith(".*") and name.startswith(rule[:-1]))
                or (rule.startswith("*.") and name.endswith(rule[1:]))
                for rule in PROTECTED_PATH_RULES
            )
            if blocked:
                raise PatchError(f"Patch targets a protected file: {rel}")
    if unsupported:
        raise PatchError(f"Patch contains unsupported metadata: {', '.join(sorted(set(unsupported)))}")
    return unique


def _status_paths(root: Path) -> set[str]:
    """Return all changed worktree paths from NUL-delimited porcelain output."""
    try:
        result = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain=v1", "-z", "--untracked-files=all"],
            capture_output=True,
            check=False,
            shell=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise PatchError(f"Could not inspect worktree changes: {exc}") from exc
    if result.returncode:
        message = result.stderr.decode(errors="replace").strip()
        raise PatchError(message or "Could not inspect worktree changes")

    records = result.stdout.split(b"\x00")
    paths: set[str] = set()
    index = 0
    while index < len(records):
        record = records[index]
        index += 1
        if not record:
            continue
        if len(record) < 4 or record[2:3] != b" ":
            raise PatchError("Git returned malformed NUL-delimited status output")
        status = record[:2].decode("ascii", errors="replace")
        current = os.fsdecode(record[3:]).replace("\\", "/")
        paths.add(current)
        if "R" in status or "C" in status:
            if index >= len(records) or not records[index]:
                raise PatchError("Git returned an incomplete rename/copy status record")
            paths.add(os.fsdecode(records[index]).replace("\\", "/"))
            index += 1
    return paths


def apply_patch(worktree_path: str | os.PathLike[str], diff: str, *, approved: bool = False) -> PatchResult:
    """Validate and apply a bounded unified diff in an ArchiGuard worktree.

    Human approval is mandatory. The function records post-apply file hashes so
    rollback can safely refuse to overwrite edits made after the patch.
    """
    if approved is not True:
        raise PatchError("Repair not applied: explicit human approval is required")
    if not isinstance(diff, str) or not diff.strip():
        raise PatchError("Patch is empty")
    if len(diff.encode("utf-8")) > _MAX_PATCH_BYTES:
        raise PatchError(f"Patch exceeds {_MAX_PATCH_BYTES} bytes")
    normalized_diff = diff.replace("\r\n", "\n")
    root = Path(worktree_path).resolve(strict=True)
    if not root.is_dir() or Path(_run_git(root, "rev-parse", "--show-toplevel").stdout.strip()).resolve() != root:
        raise PatchError("Target is not the root of a Git worktree")
    paths = _parse_paths(normalized_diff)
    added = sum(1 for line in normalized_diff.splitlines() if line.startswith("+") and not line.startswith("+++"))
    removed = sum(1 for line in normalized_diff.splitlines() if line.startswith("-") and not line.startswith("---"))
    if added + removed > _MAX_LINE_CHANGES:
        raise PatchError(f"Patch exceeds {_MAX_LINE_CHANGES} changed lines")

    status_before = _status_paths(root)
    before: dict[str, str | None] = {}
    for rel in paths:
        destination = (root / Path(*PurePosixPath(rel).parts)).resolve(strict=False)
        if root not in destination.parents:
            raise PatchError(f"Patch path escapes the worktree: {rel}")
        before[rel] = _file_hash(destination)
    _run_git(root, "apply", "--check", "--", input_text=normalized_diff)
    _run_git(root, "apply", "--", input_text=normalized_diff)
    after = {rel: _file_hash(root / Path(*PurePosixPath(rel).parts)) for rel in paths}
    changed = {rel: digest for rel, digest in after.items() if before[rel] != digest}
    if not changed:
        raise PatchError("Patch produced no file changes")
    status_after = _status_paths(root)
    expected_changed = {rel for rel in changed if rel in status_after}
    actual_changed = status_after - status_before
    actual_changed.update(rel for rel in changed if rel in status_before and rel in status_after)
    unexpected = actual_changed - expected_changed
    missing = expected_changed - actual_changed
    if unexpected or missing:
        details = []
        if unexpected:
            details.append(f"unexpected: {', '.join(sorted(unexpected))}")
        if missing:
            details.append(f"missing: {', '.join(sorted(missing))}")
        raise PatchError(f"Worktree changes do not match the patch: {'; '.join(details)}")
    return PatchResult(changed_files=changed, diff=diff, added_lines=added, removed_lines=removed)


def _file_hash(path: Path) -> str | None:
    if not path.exists():
        return None
    if not path.is_file():
        raise PatchError(f"Patch target is not a regular file: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
