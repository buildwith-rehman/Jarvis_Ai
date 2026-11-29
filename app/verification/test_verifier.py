"""Run tests and Ruff in a bounded subprocess environment."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from app.schemas import MAX_EXCERPT_CHARS, CheckStatus
from app.schemas import VerificationResult as SharedVerificationResult


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    command: tuple[str, ...]
    return_code: int | None
    duration_seconds: float
    stdout: str = ""
    stderr: str = ""
    reason: str | None = None


@dataclass(frozen=True)
class VerificationResult:
    checks: tuple[CheckResult, ...]

    @property
    def passed(self) -> bool:
        return bool(self.checks) and all(check.status == "passed" for check in self.checks)


def to_verification_results(report: VerificationResult, plan_id: str, attempt: int) -> list[SharedVerificationResult]:
    """Convert internal checks into validated shared verification records."""
    statuses = {"passed": CheckStatus.PASSED, "failed": CheckStatus.FAILED,
                "timed_out": CheckStatus.TIMED_OUT, "stopped": CheckStatus.STOPPED,
                "unavailable": CheckStatus.UNAVAILABLE}
    results = []
    for check in report.checks:
        status = statuses.get(check.status)
        if status is None:
            raise ValueError(f"Unknown check status: {check.status}")
        timed_out = status is CheckStatus.TIMED_OUT
        exit_code = check.return_code
        if status in {CheckStatus.STOPPED, CheckStatus.UNAVAILABLE}:
            exit_code = None
        output = check.stdout + (("\n" + check.stderr) if check.stderr else "")
        results.append(SharedVerificationResult(
            plan_id=plan_id, attempt=attempt, command=list(check.command) or [check.name],
            exit_code=exit_code, passed=status is CheckStatus.PASSED, status=status,
            timed_out=timed_out, duration_seconds=max(0.0, check.duration_seconds),
            output_excerpt=output[-MAX_EXCERPT_CHARS:],
        ))
    return results


@dataclass(frozen=True)
class _Execution:
    status: str
    return_code: int | None
    duration_seconds: float
    stdout: str
    stderr: str
    reason: str | None = None
    stdout_truncated: bool = False


_INHERITED_ENVIRONMENT = (
    "PATH",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "LANG",
    "LC_ALL",
)
_MAX_OUTPUT_BYTES = 10 * 1024 * 1024
_OUTPUT_EXCERPT_CHARS = 20_000
_POLL_INTERVAL_SECONDS = 0.2


def _child_environment() -> dict[str, str]:
    """Pass only runtime paths and locale settings to untrusted child tools."""
    environment = {key: os.environ[key] for key in _INHERITED_ENVIRONMENT if key in os.environ}
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    environment["PYTHONIOENCODING"] = "utf-8"
    return environment


def _read_tail(stream: tempfile._TemporaryFileWrapper | object, limit: int = _OUTPUT_EXCERPT_CHARS) -> str:
    stream.seek(0, os.SEEK_END)  # type: ignore[attr-defined]
    size = stream.tell()  # type: ignore[attr-defined]
    stream.seek(max(0, size - limit), os.SEEK_SET)  # type: ignore[attr-defined]
    return stream.read(limit).decode("utf-8", errors="replace")  # type: ignore[attr-defined]


def _read_all(stream: object, limit: int) -> tuple[str, bool]:
    stream.seek(0, os.SEEK_END)  # type: ignore[attr-defined]
    size = stream.tell()  # type: ignore[attr-defined]
    if size > limit:
        return "", True
    stream.seek(0, os.SEEK_SET)  # type: ignore[attr-defined]
    return stream.read().decode("utf-8", errors="replace"), False  # type: ignore[attr-defined]


def _kill_process_tree(process: subprocess.Popen[bytes]) -> str | None:
    """Kill the process group/tree created for a verifier command."""
    failure = None
    if os.name == "nt":
        try:
            result = subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                capture_output=True,
                check=False,
                shell=False,
                timeout=10,
                env=_child_environment(),
            )
            if result.returncode and process.poll() is None:
                failure = result.stderr.decode("utf-8", errors="replace").strip() or "taskkill failed"
        except (OSError, subprocess.TimeoutExpired) as exc:
            failure = f"taskkill failed: {exc}"
        fallback_failure = _terminate_windows_tree(process.pid)
        if fallback_failure:
            failure = f"{failure}; {fallback_failure}" if failure else fallback_failure
        else:
            failure = None
        if process.poll() is None:
            try:
                process.kill()
            except OSError as exc:
                failure = failure or f"could not kill verifier process: {exc}"
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as exc:
            failure = f"could not kill verifier process group: {exc}"
            if process.poll() is None:
                try:
                    process.kill()
                except OSError as kill_exc:
                    failure = f"{failure}; direct kill failed: {kill_exc}"

    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
            process.wait(timeout=5)
        except (OSError, subprocess.TimeoutExpired) as exc:
            failure = failure or f"could not reap verifier process: {exc}"
    return failure


def _terminate_windows_tree(root_pid: int) -> str | None:
    """Use Win32 process snapshots as a fallback if taskkill cannot kill children."""
    if os.name != "nt":
        return None
    import ctypes
    from ctypes import wintypes

    class ProcessEntry32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)
    invalid_handle = ctypes.c_void_p(-1).value
    if snapshot == invalid_handle:
        return f"could not inspect child processes (WinError {ctypes.get_last_error()})"

    parent_by_pid: dict[int, int] = {}
    try:
        entry = ProcessEntry32W()
        entry.dwSize = ctypes.sizeof(entry)
        if kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
            while True:
                parent_by_pid[entry.th32ProcessID] = entry.th32ParentProcessID
                if not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                    break
    finally:
        kernel32.CloseHandle(snapshot)

    descendants: set[int] = set()
    frontier = {root_pid}
    while frontier:
        children = {pid for pid, parent in parent_by_pid.items() if parent in frontier and pid not in descendants}
        descendants.update(children)
        frontier = children

    failures: list[str] = []
    kernel32.OpenProcess.restype = wintypes.HANDLE
    for pid in sorted(descendants, reverse=True):
        handle = kernel32.OpenProcess(0x0001 | 0x00100000, False, pid)
        if not handle:
            error_code = ctypes.get_last_error()
            if error_code not in {87, 1168}:
                failures.append(f"could not open child process {pid} (WinError {error_code})")
            continue
        try:
            if not kernel32.TerminateProcess(handle, 1):
                error_code = ctypes.get_last_error()
                if error_code != 87:
                    failures.append(f"could not terminate child process {pid} (WinError {error_code})")
            else:
                kernel32.WaitForSingleObject(handle, 5000)
        finally:
            kernel32.CloseHandle(handle)
    return "; ".join(failures) or None


def _execute(
    root: Path,
    command: Sequence[str],
    timeout: int,
    should_stop: Callable[[], bool] | None = None,
    *,
    full_stdout: bool = False,
) -> _Execution:
    started = time.monotonic()
    if should_stop is not None:
        try:
            if should_stop():
                return _Execution("stopped", None, 0.0, "", "", "Stop requested before process start")
        except Exception as exc:  # noqa: BLE001 - convert callback failures into an explicit failed result
            return _Execution("failed", None, 0.0, "", "", f"Stop callback failed: {exc}")

    with tempfile.TemporaryFile(mode="w+b") as stdout_file, tempfile.TemporaryFile(mode="w+b") as stderr_file:
        kwargs: dict[str, object] = {
            "cwd": root,
            "stdout": stdout_file,
            "stderr": stderr_file,
            "env": _child_environment(),
            "shell": False,
        }
        if os.name == "nt":
            kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True
        try:
            process = subprocess.Popen(list(command), **kwargs)  # type: ignore[arg-type]
        except OSError as exc:
            return _Execution("unavailable", None, time.monotonic() - started, "", "", str(exc))

        status = "completed"
        reason = None
        while process.poll() is None:
            if should_stop is not None:
                try:
                    stop_requested = should_stop()
                except Exception as exc:  # noqa: BLE001 - stop callback failures must terminate the child
                    status = "failed"
                    reason = f"Stop callback failed: {exc}"
                    kill_error = _kill_process_tree(process)
                    if kill_error:
                        reason = f"{reason}; {kill_error}"
                    break
                if stop_requested:
                    status = "stopped"
                    reason = "Stop requested"
                    kill_error = _kill_process_tree(process)
                    if kill_error:
                        reason = f"{reason}; {kill_error}"
                    break
            if time.monotonic() - started >= timeout:
                status = "timed_out"
                reason = f"Exceeded {timeout} second timeout"
                kill_error = _kill_process_tree(process)
                if kill_error:
                    reason = f"{reason}; {kill_error}"
                break
            time.sleep(_POLL_INTERVAL_SECONDS)

        if process.poll() is None:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                kill_error = _kill_process_tree(process)
                reason = f"{reason or 'Verifier process did not stop'}{'; ' + kill_error if kill_error else ''}"
                status = "failed"

        if full_stdout:
            stdout, truncated = _read_all(stdout_file, _MAX_OUTPUT_BYTES)
        else:
            stdout, truncated = _read_tail(stdout_file), False
        stderr = _read_tail(stderr_file)
        return _Execution(
            status,
            process.returncode,
            time.monotonic() - started,
            stdout,
            stderr,
            reason,
            truncated,
        )


def _check_result(name: str, command: Sequence[str], execution: _Execution) -> CheckResult:
    status = execution.status
    if status == "completed":
        status = "passed" if execution.return_code == 0 else "failed"
    return CheckResult(
        name=name,
        status=status,
        command=tuple(command),
        return_code=execution.return_code,
        duration_seconds=execution.duration_seconds,
        stdout=execution.stdout[-_OUTPUT_EXCERPT_CHARS:],
        stderr=execution.stderr[-_OUTPUT_EXCERPT_CHARS:],
        reason=execution.reason,
    )


def _ruff_command() -> list[str] | None:
    if importlib.util.find_spec("ruff") is not None:
        return [sys.executable, "-m", "ruff", "check", "--output-format=json", "."]
    executable = shutil.which("ruff")
    if executable:
        return [executable, "check", "--output-format=json", "."]
    return None


def _parse_ruff_fingerprints(root: Path, output: str) -> Counter[str]:
    try:
        diagnostics = json.loads(output)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Ruff returned invalid JSON: {exc}") from exc
    if not isinstance(diagnostics, list):
        raise TypeError("Ruff JSON output must be a list")
    fingerprints: Counter[str] = Counter()
    for item in diagnostics:
        if not isinstance(item, dict):
            raise TypeError("Ruff JSON diagnostic must be an object")
        filename = item.get("filename")
        code = item.get("code")
        if not isinstance(filename, str) or not isinstance(code, str) or not code:
            raise TypeError("Ruff JSON diagnostic is missing filename or code")
        path = Path(filename)
        if path.is_absolute():
            try:
                normalized = path.resolve().relative_to(root).as_posix()
            except ValueError as exc:
                raise ValueError(f"Ruff returned a path outside the worktree: {filename}") from exc
        else:
            normalized = Path(filename.replace("\\", "/")).as_posix()
        fingerprints[f"{normalized}:{code}"] += 1
    return fingerprints


def collect_ruff_fingerprints(
    worktree_path: str | os.PathLike[str], *, timeout_seconds: int = 120
) -> Counter[str]:
    """Collect Ruff ``file:code`` findings for use as a pre-repair baseline."""
    root = Path(worktree_path).resolve(strict=True)
    command = _ruff_command()
    if command is None:
        raise RuntimeError("Ruff executable was not found")
    execution = _execute(root, command, timeout_seconds, full_stdout=True)
    if execution.status != "completed":
        raise RuntimeError(execution.reason or f"Ruff baseline collection {execution.status}")
    if execution.return_code not in {0, 1}:
        raise RuntimeError(f"Ruff baseline collection exited with code {execution.return_code}: {execution.stderr}")
    if execution.stdout_truncated:
        raise RuntimeError(f"Ruff JSON output exceeded {_MAX_OUTPUT_BYTES} bytes")
    try:
        return _parse_ruff_fingerprints(root, execution.stdout)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(str(exc)) from exc


def _run_ruff(
    root: Path,
    timeout_seconds: int,
    baseline: Counter[str],
    should_stop: Callable[[], bool] | None,
) -> CheckResult:
    command = _ruff_command()
    if command is None:
        return CheckResult("ruff", "unavailable", (), None, 0.0, reason="ruff executable was not found")
    execution = _execute(root, command, timeout_seconds, should_stop, full_stdout=True)
    if execution.status != "completed":
        return _check_result("ruff", command, execution)
    if execution.return_code not in {0, 1}:
        return _check_result(
            "ruff",
            command,
            _Execution(
                "failed", execution.return_code, execution.duration_seconds,
                execution.stdout, execution.stderr,
                f"Ruff exited with code {execution.return_code}", execution.stdout_truncated,
            ),
        )
    if execution.stdout_truncated:
        return _check_result(
            "ruff", command,
            _Execution("failed", execution.return_code, execution.duration_seconds,
                       "", execution.stderr, f"Ruff JSON output exceeded {_MAX_OUTPUT_BYTES} bytes"),
        )
    try:
        current = _parse_ruff_fingerprints(root, execution.stdout)
    except (TypeError, ValueError) as exc:
        return _check_result(
            "ruff", command,
            _Execution("failed", execution.return_code, execution.duration_seconds,
                       execution.stdout, execution.stderr, str(exc)),
        )
    new_findings = current - baseline
    if new_findings:
        details = ", ".join(
            f"{key} (baseline {baseline[key]}, current {current[key]})"
            for key in sorted(new_findings)
        )
        reason = f"New Ruff findings: {details}"
        status = "failed"
    else:
        reason = None
        status = "passed"
    return CheckResult(
        "ruff", status, tuple(command), execution.return_code, execution.duration_seconds,
        stdout=f"{sum(current.values())} finding(s); {sum((current & baseline).values())} matched baseline",
        stderr=execution.stderr,
        reason=reason,
    )


def run_verification(
    worktree_path: str | os.PathLike[str],
    *,
    timeout_seconds: int = 120,
    include_ruff: bool = True,
    should_stop: Callable[[], bool] | None = None,
    baseline_ruff: Counter[str] | set[str] | None = None,
) -> VerificationResult:
    """Run pytest and Ruff with a restricted environment and stoppable process trees."""
    if not 1 <= timeout_seconds <= 1800:
        raise ValueError("timeout_seconds must be between 1 and 1800")
    root = Path(worktree_path).resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"Verification path is not a directory: {root}")

    checks: list[CheckResult] = []
    if importlib.util.find_spec("pytest") is not None:
        pytest_command = [sys.executable, "-m", "pytest", "-q"]
    else:
        pytest_executable = shutil.which("pytest")
        pytest_command = [pytest_executable, "-q"] if pytest_executable else None
    if pytest_command is None:
        checks.append(CheckResult("pytest", "unavailable", (), None, 0.0, reason="pytest executable was not found"))
    else:
        execution = _execute(root, pytest_command, timeout_seconds, should_stop)
        checks.append(_check_result("pytest", pytest_command, execution))
    if checks[-1].status == "stopped":
        return VerificationResult(tuple(checks))

    if include_ruff:
        if isinstance(baseline_ruff, Counter):
            baseline = baseline_ruff
        elif baseline_ruff is None:
            baseline = Counter()
        else:
            baseline = Counter({fingerprint: 1 for fingerprint in baseline_ruff})
        checks.append(_run_ruff(root, timeout_seconds, baseline, should_stop))
    return VerificationResult(tuple(checks))
