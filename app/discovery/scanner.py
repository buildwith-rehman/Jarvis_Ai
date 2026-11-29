"""Discover safe repository paths and bounded Python imports through Git."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

from app.discovery.graph import top_level_imports
from app.safety.protected import is_protected
from app.schemas import RepositoryContext, is_safe_rel_path

_MAX_FILES = 5000
_MAX_GRAPH_FILES = 3000
_MAX_PYTHON_BYTES = 1024 * 1024
_MANIFEST_NAMES = {"pyproject.toml", "setup.py", "setup.cfg", "pipfile", "tox.ini"}


def _git(root: Path, *args: str) -> bytes:
    try:
        result = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True,
            timeout=10,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError("Repository discovery could not query Git") from exc
    if result.returncode:
        raise ValueError("Path is not a readable Git work tree")
    return result.stdout


def _is_symlink(root: Path, rel_path: str) -> bool:
    """Check each component without following a repository symlink."""
    current = root
    for component in rel_path.split("/"):
        current = current / component
        try:
            if current.is_symlink():
                return True
        except OSError:
            return True
    return False


def _is_test_file(path: str) -> bool:
    parts = path.split("/")
    filename = parts[-1].casefold()
    return any(part.casefold() in {"test", "tests"} for part in parts[:-1]) or (
        filename.startswith("test_") and filename.endswith(".py")
    ) or (filename.endswith("_test.py"))


def _is_manifest(path: str) -> bool:
    name = path.rsplit("/", 1)[-1].casefold()
    return name in _MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt"))


class RepositoryDiscovery:
    """Implement the engine Discovery port using Git's tracked/untracked list."""

    def build_context(self, repo_path: str) -> RepositoryContext:
        requested_path = Path(repo_path).expanduser()
        if not requested_path.exists():
            raise ValueError("Repository path does not exist")
        if not requested_path.is_dir():
            raise ValueError("Repository path must be a directory")
        requested = requested_path.resolve(strict=True)
        try:
            root_text = _git(requested, "rev-parse", "--show-toplevel").decode("utf-8", errors="strict").strip()
            root = Path(root_text).resolve(strict=True)
        except (ValueError, OSError, UnicodeError):
            raise ValueError("path is not a repository root") from None
        requested_real = os.path.normcase(os.path.realpath(requested))
        root_real = os.path.normcase(os.path.realpath(root))
        if root_real != requested_real:
            raise ValueError("path is not a repository root")
        raw_paths = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
        paths: list[str] = []
        skipped: list[str] = []
        warnings: list[str] = []
        for raw_name in raw_paths.split(b"\x00"):
            if not raw_name:
                continue
            decoded = raw_name.decode("utf-8", errors="surrogateescape")
            if any(0xD800 <= ord(char) <= 0xDFFF for char in decoded):
                skipped.append("UNREPRESENTABLE_PATH: <redacted>")
                continue
            normalized = decoded.replace("\\", "/")
            if not is_safe_rel_path(normalized):
                skipped.append("UNSAFE_PATH: <redacted>")
                continue
            if _is_symlink(root, normalized):
                skipped.append("SYMLINK: <redacted>")
                continue
            paths.append(normalized)

        paths = sorted(set(paths))
        if len(paths) > _MAX_FILES:
            warnings.append(f"file limit reached; {len(paths) - _MAX_FILES} additional paths omitted")
            paths = paths[:_MAX_FILES]
        test_files = [path for path in paths if _is_test_file(path)]
        manifests = [path for path in paths if _is_manifest(path)]

        import_graph: dict[str, list[str]] = {}
        python_paths = [path for path in paths if path.casefold().endswith(".py")]
        if len(python_paths) > _MAX_GRAPH_FILES:
            warnings.append(f"import graph limit reached; {len(python_paths) - _MAX_GRAPH_FILES} Python files omitted")
            python_paths = python_paths[:_MAX_GRAPH_FILES]
        for rel_path in python_paths:
            if is_protected(rel_path):
                continue
            source_path = root.joinpath(*rel_path.split("/"))
            try:
                if source_path.stat().st_size > _MAX_PYTHON_BYTES:
                    warnings.append(f"Python file too large for import graph: {rel_path}")
                    continue
                with source_path.open("rb") as stream:
                    source_bytes = stream.read(_MAX_PYTHON_BYTES + 1)
            except (OSError, UnicodeError):
                warnings.append(f"Python file unreadable for import graph: {rel_path}")
                continue
            if len(source_bytes) > _MAX_PYTHON_BYTES:
                warnings.append(f"Python file too large for import graph: {rel_path}")
                continue
            try:
                source = source_bytes.decode("utf-8")
                import_graph[rel_path] = top_level_imports(source)
            except (UnicodeDecodeError, SyntaxError, ValueError):
                warnings.append(f"syntax error in {rel_path}")

        if not paths:
            warnings.append("no files")
        return RepositoryContext(
            root=str(root),
            files=paths,
            test_files=test_files,
            manifests=manifests,
            import_graph=import_graph,
            skipped=skipped,
            warnings=warnings,
        )


def build_context(repo_path: str) -> RepositoryContext:
    """Module-level convenience wrapper for the engine discovery port."""
    return RepositoryDiscovery().build_context(repo_path)
