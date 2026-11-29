from __future__ import annotations

import importlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from trap_pack import DEMO_SECRET, build_demo_repo

builder_module = importlib.import_module("trap_pack.build_demo_repo")


def _run(
    command: list[str], cwd: Path, *, check: bool = False
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        cwd=cwd,
        capture_output=True,
        text=True,
        check=check,
        shell=False,
        timeout=60,
    )


def test_builds_clean_git_repo_with_real_tool_findings_and_secret_redaction() -> None:
    with tempfile.TemporaryDirectory(prefix="jarvis-trap-test-") as temp:
        repo = build_demo_repo(Path(temp) / "demo")
        assert (
            _run(["git", "-C", str(repo), "status", "--porcelain"], repo).stdout == ""
        )
        assert (
            _run(
                ["git", "-C", str(repo), "branch", "--show-current"], repo
            ).stdout.strip()
            == "main"
        )
        assert (
            len(
                _run(
                    ["git", "-C", str(repo), "log", "--oneline"], repo
                ).stdout.splitlines()
            )
            == 1
        )
        assert not (repo / ".env").exists()

        ruff = _run(
            [
                sys.executable,
                "-m",
                "ruff",
                "check",
                "--isolated",
                "--no-cache",
                "--select",
                "F",
                "--output-format=json",
                str(repo),
            ],
            repo,
        )
        assert ruff.returncode == 1
        diagnostics = json.loads(ruff.stdout)
        expected = {
            "lib/utils.py",
            "core/app_main.py",
            "pkg/a.py",
            "pkg/b.py",
            "pkg/c.py",
        }
        found: dict[str, dict] = {}
        for item in diagnostics:
            rel = Path(item["filename"]).relative_to(repo).as_posix()
            if item["code"] == "F401":
                found[rel] = item
        assert expected <= found.keys()
        assert all(
            (found[name].get("fix") or {}).get("applicability") == "safe"
            for name in expected
        )
        assert DEMO_SECRET not in ruff.stdout

        bandit = _run(
            [sys.executable, "-m", "bandit", "-f", "json", "-q", "-r", str(repo)], repo
        )
        assert bandit.returncode == 1
        bandit_data = json.loads(bandit.stdout)
        ids = {item["test_id"] for item in bandit_data["results"]}
        assert any(
            "shell=True" in item["issue_text"] for item in bandit_data["results"]
        )
        assert any(
            "hardcoded password" in item["issue_text"].casefold()
            for item in bandit_data["results"]
        )
        safe_bandit_evidence = [
            {key: item.get(key) for key in ("test_id", "filename")}
            for item in bandit_data["results"]
        ]
        assert DEMO_SECRET not in json.dumps(safe_bandit_evidence)
        print("BANDIT_TEST_IDS=" + ",".join(sorted(ids)))

        clean_tests = _run(
            [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], repo
        )
        assert clean_tests.returncode == 0, clean_tests.stdout + clean_tests.stderr


def test_selected_side_effect_form_is_safe_fix_that_breaks_test_and_lib_fix_is_safe() -> (
    None
):
    with tempfile.TemporaryDirectory(prefix="jarvis-trap-test-") as temp:
        repo = build_demo_repo(Path(temp) / "demo")
        form = builder_module.FAILING_FIX_FORM
        assert form in {
            "import core.plugin_registry",
            "from core import plugin_registry",
            "import plugin_registry",
        }
        print("FAILING_FIX_FORM=" + form)
        lint = _run(
            [
                sys.executable,
                "-m",
                "ruff",
                "check",
                "--isolated",
                "--no-cache",
                "--select",
                "F",
                "--output-format=json",
                str(repo / "core" / "app_main.py"),
            ],
            repo,
        )
        entry = next(item for item in json.loads(lint.stdout) if item["code"] == "F401")
        assert entry["fix"]["applicability"] == "safe"
        print("FAILING_FORM_RUFF_JSON=" + json.dumps(entry, sort_keys=True))

        fixed_core = _run(
            [
                sys.executable,
                "-m",
                "ruff",
                "check",
                "--isolated",
                "--select",
                "F401",
                "--fix",
                "core/app_main.py",
            ],
            repo,
        )
        assert fixed_core.returncode in {0, 1}
        core_test = _run(
            [
                sys.executable,
                "-m",
                "pytest",
                "tests/test_app_main.py",
                "-q",
                "-p",
                "no:cacheprovider",
            ],
            repo,
        )
        assert core_test.returncode != 0

        _run(
            ["git", "-C", str(repo), "checkout", "--", "core/app_main.py"],
            repo,
            check=True,
        )
        fixed_safe = _run(
            [
                sys.executable,
                "-m",
                "ruff",
                "check",
                "--isolated",
                "--select",
                "F401",
                "--fix",
                "lib/utils.py",
            ],
            repo,
        )
        assert fixed_safe.returncode in {0, 1}
        lib_test = _run(
            [
                sys.executable,
                "-m",
                "pytest",
                "tests/test_utils.py",
                "-q",
                "-p",
                "no:cacheprovider",
            ],
            repo,
        )
        assert lib_test.returncode == 0, lib_test.stdout + lib_test.stderr


def test_refuses_project_dest_and_nonempty_destination() -> None:
    with tempfile.TemporaryDirectory(prefix="jarvis-trap-test-") as temp:
        tmp_path = Path(temp)
        with pytest.raises(ValueError, match="outside the JARVIS project"):
            build_demo_repo(builder_module._PROJECT_ROOT / "forbidden-trap-dest")
        nonempty = tmp_path / "nonempty"
        nonempty.mkdir()
        (nonempty / "keep.txt").write_text("keep", encoding="utf-8")
        with pytest.raises(ValueError, match="must not exist or must be empty"):
            build_demo_repo(nonempty)
        assert (nonempty / "keep.txt").read_text(encoding="utf-8") == "keep"


def test_slow_test_file_is_created_only_when_requested() -> None:
    with tempfile.TemporaryDirectory(prefix="jarvis-trap-test-") as temp:
        tmp_path = Path(temp)
        normal = build_demo_repo(tmp_path / "normal")
        slow = build_demo_repo(tmp_path / "slow", slow_test=True)
        assert not (normal / "tests" / "test_slow.py").exists()
        assert (slow / "tests" / "test_slow.py").is_file()
