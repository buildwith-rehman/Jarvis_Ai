from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

import pytest

from app.discovery import RepositoryDiscovery, build_context


def _git(root: Path, *args: str) -> bytes:
    result = subprocess.run(["git", "-C", str(root), *args], capture_output=True, check=True, shell=False)
    return result.stdout


def _repo(path: Path) -> Path:
    path.mkdir()
    _git(path, "init", "-b", "main")
    _git(path, "config", "user.email", "tests@example.invalid")
    _git(path, "config", "user.name", "Discovery Tests")
    return path


def _commit(root: Path) -> None:
    _git(root, "add", "-A")
    _git(root, "commit", "-m", "fixture")


def test_normal_repo_lists_tests_manifests_and_import_graph(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_sample.py").write_text("import os.path\nfrom xml.etree import ElementTree\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "sample_test.py").write_text("import pathlib\n", encoding="utf-8")
    (repo / "requirements-dev.txt").write_text("pytest\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text("[project]\nname='fixture'\n", encoding="utf-8")
    _commit(repo)
    context = RepositoryDiscovery().build_context(str(repo))
    assert context.root == str(repo.resolve())
    assert context.test_files == ["src/sample_test.py", "tests/test_sample.py"]
    assert context.manifests == ["pyproject.toml", "requirements-dev.txt"]
    assert context.import_graph["tests/test_sample.py"] == ["os", "xml"]


def test_repository_root_is_accepted_but_repo_subdirectory_is_rejected(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    nested = repo / "nested"
    nested.mkdir()
    (nested / "sample.py").write_text("value = 1\n", encoding="utf-8")
    _commit(repo)

    assert build_context(str(repo)).root == str(repo.resolve())
    with pytest.raises(ValueError, match="path is not a repository root"):
        build_context(str(nested))


def test_tracked_env_is_listed_but_never_opened(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _repo(tmp_path / "repo")
    secret_path = repo / ".env"
    secret_path.write_text("SENTINEL_DISCOVERY_SECRET=do-not-read\n", encoding="utf-8")
    (repo / "safe.py").write_text("import os\n", encoding="utf-8")
    _commit(repo)
    real_open = Path.open
    opened: list[str] = []

    def guarded_open(path: Path, *args, **kwargs):
        opened.append(os.fspath(path))
        assert path.name != ".env"
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", guarded_open)
    context = build_context(str(repo))
    assert ".env" in context.files
    assert ".env" not in context.import_graph
    assert all(Path(name).name != ".env" for name in opened)


def test_spaces_and_non_ascii_paths_are_preserved(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    (repo / "a space").mkdir()
    (repo / "a space" / "café.py").write_text("import json\n", encoding="utf-8")
    _commit(repo)
    context = build_context(str(repo))
    assert "a space/café.py" in context.files
    assert context.import_graph["a space/café.py"] == ["json"]


@pytest.mark.skipif(os.name == "nt", reason="Windows disallows colon and reserved device names in file paths")
def test_unsafe_names_are_skipped_without_crashing(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    (repo / "con.py").write_text("value = 1\n", encoding="utf-8")
    (repo / "a:b.txt").write_text("plain text\n", encoding="utf-8")
    _commit(repo)
    context = build_context(str(repo))
    assert "con.py" not in context.files
    assert "a:b.txt" not in context.files
    assert len(context.skipped) == 2
    assert all("<redacted>" in reason for reason in context.skipped)


def test_symlinks_are_skipped_or_skip_when_not_permitted(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    outside = tmp_path / "outside.py"
    outside.write_text("import os\n", encoding="utf-8")
    link = repo / "linked.py"
    try:
        link.symlink_to(outside)
    except OSError as exc:
        pytest.skip(f"symlink creation is not permitted: {exc}")
    _git(repo, "add", "-f", "linked.py")
    _git(repo, "commit", "-m", "symlink fixture")
    context = build_context(str(repo))
    assert "linked.py" not in context.files
    assert context.skipped == ["SYMLINK: <redacted>"]


def test_syntax_error_warns_without_failing(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    (repo / "broken.py").write_text("def broken(:\n", encoding="utf-8")
    _commit(repo)
    context = build_context(str(repo))
    assert "broken.py" in context.files
    assert "broken.py" not in context.import_graph
    assert "syntax error in broken.py" in context.warnings


def test_empty_repo_is_valid_with_warning(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    context = build_context(str(repo))
    assert context.files == []
    assert "no files" in context.warnings


def test_non_git_directory_and_file_path_raise_value_error(tmp_path: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="jarvis-non-git-") as external:
        non_git = Path(external) / "plain"
        non_git.mkdir()
        with pytest.raises(ValueError, match="path is not a repository root"):
            build_context(str(non_git))
    inside_project_non_git = tmp_path / "plain-inside-project"
    inside_project_non_git.mkdir()
    with pytest.raises(ValueError, match="path is not a repository root"):
        build_context(str(inside_project_non_git))
    regular_file = tmp_path / "file.txt"
    regular_file.write_text("x", encoding="utf-8")
    with pytest.raises(ValueError, match="directory"):
        build_context(str(regular_file))


def test_missing_path_raises_value_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="does not exist"):
        build_context(str(tmp_path / "missing"))


def test_file_cap_warns_and_limits_context(tmp_path: Path) -> None:
    repo = _repo(tmp_path / "repo")
    for index in range(5001):
        (repo / f"item-{index:04}.txt").write_text("x", encoding="utf-8")
    context = build_context(str(repo))
    assert len(context.files) == 5000
    assert any("file limit reached" in warning for warning in context.warnings)
