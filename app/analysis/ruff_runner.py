"""Bounded Ruff analysis with schema-validated, redacted findings."""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from app.schemas import (
    MAX_MESSAGE_CHARS,
    AnalysisResult,
    Finding,
    FindingSource,
    FindingStatus,
    FixApplicability,
    ModuleError,
    RepositoryContext,
    Severity,
    ToolRun,
    is_safe_rel_path,
)

_EXCLUDES = ".venv,venv,__pycache__,.git,node_modules"
_ALLOW = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL")
_MAX = 5 * 1024 * 1024


def _env() -> dict[str, str]:
    result = {key: os.environ[key] for key in _ALLOW if key in os.environ}
    result.update(PYTHONIOENCODING="utf-8", PYTHONDONTWRITEBYTECODE="1")
    return result


def _run(tool: str, command: list[str], root: Path, timeout: int) -> tuple[str, int | None, float, ModuleError | None]:
    start = time.monotonic()
    try:
        result = subprocess.run(command, cwd=root, capture_output=True, timeout=timeout, check=False, shell=False, env=_env())
    except FileNotFoundError:
        return "", None, time.monotonic()-start, ModuleError(code="TOOL_MISSING", message=f"{tool} is unavailable", recoverable=True)
    except subprocess.TimeoutExpired:
        return "", None, time.monotonic()-start, ModuleError(code="TOOL_TIMEOUT", message=f"{tool} exceeded its timeout", recoverable=True)
    except OSError:
        return "", None, time.monotonic()-start, ModuleError(code="TOOL_EXECUTION_FAILED", message=f"{tool} could not run", recoverable=True)
    duration = time.monotonic()-start
    if len(result.stdout) + len(result.stderr) > _MAX:
        return "", result.returncode, duration, ModuleError(code="OUTPUT_TOO_LARGE", message=f"{tool} output exceeded the size limit", recoverable=True)
    if result.returncode not in {0, 1}:
        return "", result.returncode, duration, ModuleError(code="TOOL_FAILED", message=f"{tool} exited with code {result.returncode}", recoverable=True)
    try:
        output = result.stdout.decode("utf-8")
    except UnicodeDecodeError:
        return "", result.returncode, duration, ModuleError(code="INVALID_OUTPUT", message=f"{tool} output was not UTF-8 JSON", recoverable=True)
    return output, result.returncode, duration, None


def _version(name: str) -> str | None:
    try:
        result = subprocess.run([sys.executable, "-m", name, "--version"], capture_output=True, timeout=5, check=False, shell=False, env=_env())
        return (result.stdout + result.stderr).decode("utf-8", errors="replace").strip()[:128] if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _relative(root: Path, filename: str) -> str | None:
    try:
        candidate = Path(filename)
        if not candidate.is_absolute():
            candidate = root / candidate
        rel = candidate.resolve().relative_to(root).as_posix()
        return rel if is_safe_rel_path(rel) else None
    except (OSError, ValueError):
        return None


def _ruff_findings(root: Path, output: str) -> tuple[list[Finding], int]:
    data = json.loads(output)
    if not isinstance(data, list):
        raise TypeError("Ruff JSON must be a list")
    findings, skipped, seen = [], 0, set()
    for item in data:
        if not isinstance(item, dict):
            raise TypeError("Ruff JSON entry must be an object")
        rel = _relative(root, item.get("filename", ""))
        loc = item.get("location") or {}
        line = loc.get("row")
        code = item.get("code")
        if rel is None:
            skipped += 1; continue
        if not isinstance(line, int) or line < 1 or not isinstance(code, str):
            continue
        column = loc.get("column")
        key = ("ruff", code, rel, line, column)
        if key in seen: continue
        seen.add(key)
        entry = {k: item[k] for k in ("code", "message", "filename", "location", "end_location", "url") if k in item}
        entry["filename"] = rel
        fix = item.get("fix")
        if isinstance(fix, dict) and "applicability" in fix:
            entry["fix"] = {"applicability": fix["applicability"]}
        applicability = {"safe": FixApplicability.SAFE, "unsafe": FixApplicability.UNSAFE}.get(str((fix or {}).get("applicability", "")).casefold(), FixApplicability.NONE)
        ident = "ruff-" + hashlib.sha256(f"ruff|{code}|{rel}|{line}|{column}".encode()).hexdigest()[:10]
        findings.append(Finding(id=ident, tool="ruff", rule_id=code, file=rel, line=line,
            end_line=(item.get("end_location") or {}).get("row"), column=column, severity=Severity.LOW,
            message=str(item.get("message", "")), evidence=json.dumps(entry, sort_keys=True)[:8000],
            status=FindingStatus.UNVERIFIED, source=FindingSource.TOOL, fix_applicability=applicability))
    return findings, skipped


def analyze(ctx_or_path: RepositoryContext | str | os.PathLike[str], repo_path: str | None = None, *, timeout: int = 60) -> AnalysisResult:
    """Analyze one repository; per-tool failures are returned, never hidden."""
    selected = repo_path if repo_path is not None else (ctx_or_path.root if isinstance(ctx_or_path, RepositoryContext) else ctx_or_path)
    root = Path(selected).expanduser().resolve(strict=True)
    if not root.is_dir(): raise ValueError("Repository root must be a directory")
    excludes = ["--exclude", _EXCLUDES]
    findings: list[Finding] = []; runs: list[ToolRun] = []
    ruff_command = [sys.executable, "-m", "ruff", "check", "--isolated", "--no-cache", "--ignore-noqa", "--output-format", "json", *excludes, "--", str(root)]
    output, code, duration, error = _run("ruff", ruff_command, root, timeout)
    skipped = 0
    if error is None:
        try:
            parsed, skipped = _ruff_findings(root, output)
            findings.extend(parsed)
        except (ValueError, TypeError, KeyError, json.JSONDecodeError):
            error = ModuleError(code="INVALID_JSON", message="ruff returned invalid JSON", recoverable=True)
    if skipped:
        error = ModuleError(code="UNSAFE_PATHS_SKIPPED", message=f"{skipped} findings skipped", recoverable=True)
    runs.append(ToolRun(tool="ruff", version=_version("ruff"), command=ruff_command, exit_code=code, timed_out=bool(error and error.code == "TOOL_TIMEOUT"), duration_seconds=duration, error=error))
    with tempfile.TemporaryDirectory(prefix="jarvis-m2f2-") as temp_dir:
        config = Path(temp_dir) / "bandit.ini"
        config.write_text("[bandit]\n", encoding="utf-8")
        command = [sys.executable, "-m", "bandit", "-r", str(root), "-f", "json", "-q", "--ignore-nosec", "-x", _EXCLUDES, "--ini", str(config)]
        output, code, duration, error = _run("bandit", command, root, timeout)
        skipped = 0
        if error is None:
            try:
                parsed, skipped = _bandit_findings(root, output)
                findings.extend(parsed)
            except (ValueError, TypeError, KeyError, json.JSONDecodeError):
                error = ModuleError(code="INVALID_JSON", message="bandit returned invalid JSON", recoverable=True)
        if skipped:
            error = ModuleError(code="UNSAFE_PATHS_SKIPPED", message=f"{skipped} findings skipped", recoverable=True)
        runs.append(ToolRun(tool="bandit", version=_version("bandit"), command=command, exit_code=code, timed_out=bool(error and error.code == "TOOL_TIMEOUT"), duration_seconds=duration, error=error))
    findings.sort(key=lambda f: (f.file, f.line, f.rule_id, f.tool))
    return AnalysisResult(findings=findings, tool_runs=runs)


def _bandit_findings(root: Path, output: str) -> tuple[list[Finding], int]:
    data = json.loads(output)
    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        raise TypeError("Bandit JSON must contain results")
    findings, skipped, seen = [], 0, set()
    for item in data["results"]:
        rel = _relative(root, item.get("filename", "")); line = item.get("line_number"); rule = item.get("test_id")
        if rel is None: skipped += 1; continue
        if not isinstance(line, int) or line < 1 or not isinstance(rule, str): continue
        raw_col = item.get("col_offset")
        col = raw_col + 1 if isinstance(raw_col, int) else None
        key = ("bandit", rule, rel, line, col)
        if key in seen: continue
        seen.add(key)
        whitelist = ("test_id", "test_name", "issue_severity", "issue_confidence", "issue_text", "filename", "line_number", "col_offset", "more_info")
        entry = {k: item[k] for k in whitelist if k in item}; entry["filename"] = rel
        if isinstance(entry.get("issue_text"), str):
            entry["issue_text"] = re.sub(r"(['\"]).*?\1", "[redacted]", entry["issue_text"])
        severity = {"LOW": Severity.LOW, "MEDIUM": Severity.MEDIUM, "HIGH": Severity.HIGH}.get(str(item.get("issue_severity", "LOW")).upper(), Severity.LOW)
        ident = "bandit-" + hashlib.sha256(f"bandit|{rule}|{rel}|{line}|{col}".encode()).hexdigest()[:10]
        findings.append(Finding(id=ident, tool="bandit", rule_id=rule, file=rel, line=line, column=col,
            severity=severity, message=str(entry.get("issue_text", ""))[:MAX_MESSAGE_CHARS], evidence=json.dumps(entry, sort_keys=True)[:8000],
            status=FindingStatus.UNVERIFIED, source=FindingSource.TOOL,
            confidence={"LOW": "LOW", "MEDIUM": "MEDIUM", "HIGH": "HIGH"}.get(str(item.get("issue_confidence", "")).upper())))
    return findings, skipped
