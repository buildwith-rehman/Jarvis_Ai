"""Build safe, schema-validated reports from completed engine records."""
from __future__ import annotations

import os
import re
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from app.orchestrator.engine import RunRecord
from app.schemas import FindingStatus, RunReport, RunState

_BASE_LIMITATIONS = [
    "No LLM is used in this build (allow_llm is ignored).",
    "Tests run the scanned repository's code; there is no sandbox.",
    "Injection scanning only detects known text patterns.",
    "The audit log is append-only but not tamper-proof.",
    "Run state is held in memory; only audit events survive a restart.",
    "Retries are not implemented; a failed verification is rolled back.",
    "Only one run per repository at a time; local use only.",
    "Bandit findings are reported but not auto-fixed.",
]


def _redact_report(report: RunReport, record: RunRecord) -> RunReport:
    """Replace machine-specific paths in the report without changing audit data."""
    replacements: list[tuple[str, str]] = []

    def add_path(value: str | os.PathLike[str] | None, replacement: str) -> None:
        if value is None:
            return
        path = os.fspath(value)
        if not path:
            return
        variants = {path, path.replace("\\", "/"), path.replace("/", "\\")}
        for variant in variants:
            replacements.append((variant.rstrip("\\/"), replacement))

    add_path(record.repo_path, "<DEMO_REPO>")
    if record.context is not None:
        add_path(record.context.root, "<DEMO_REPO>")
    for execution in record.executions:
        worktree = Path(execution.worktree_path)
        add_path(worktree, "<WORKSPACE>/wt/" + worktree.name)
        # GitRepairer stores worktrees under <workspace>/wt/<plan-id>.
        if worktree.parent.name == "wt":
            add_path(worktree.parent.parent, "<WORKSPACE>")
    for patch in record.patches:
        add_path(patch.diff_path, "<WORKSPACE>/patches/" + Path(patch.diff_path).name)
    add_path(sys.executable, "python")
    add_path(Path.home(), "<HOME>")
    add_path(tempfile.gettempdir(), "<TEMP>")
    replacements.sort(key=lambda item: len(item[0]), reverse=True)

    def redact(value: object) -> object:
        if isinstance(value, str):
            result = value
            for original, replacement in replacements:
                result = result.replace(original, replacement)
            # Catch drive-absolute paths embedded in tool output that were not
            # among the known repo/workspace/home/temp roots.
            result = re.sub(r"(?i)\b[A-Z]:[\\/][^\s\"'<>]+", "<LOCAL_PATH>", result)
            return result
        if isinstance(value, list):
            return [redact(item) for item in value]
        if isinstance(value, dict):
            return {key: redact(item) for key, item in value.items()}
        return value

    return RunReport.model_validate(redact(report.model_dump(mode="python")))


def build_report(record: RunRecord, *, extra_limitations: Sequence[str] = ()) -> RunReport | dict:
    """Build a RunReport, returning a redacted degraded record on validation error."""
    limitations = list(_BASE_LIMITATIONS) + list(extra_limitations)
    limitations.extend(
        f"{run.tool} reported an analysis error ({run.error.code})."
        for run in record.tool_runs if run.error is not None
    )
    patterns = sorted({alert.pattern_id for alert in record.injection_alerts})
    security = [f"Injection pattern detected: {pattern}." for pattern in patterns]
    if record.rollbacks:
        security.extend("A rollback was recorded; inspect its proof." for item in record.rollbacks if not item.success)
    if record.context and record.context.warnings:
        security.append("Repository discovery reported warnings.")
    try:
        if record.finished_at is None or record.status.state not in {RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}:
            raise ValueError("report requires terminal run state")
        confirmed = [item for item in record.findings if item.status is FindingStatus.CONFIRMED]
        potential = [item for item in record.findings if item.status in {FindingStatus.POTENTIAL, FindingStatus.UNVERIFIED}]
        report = RunReport(
            run_id=record.run_id, repo_path=record.repo_path, started_at=record.started_at,
            finished_at=record.finished_at, final_state=record.status.state, repository=record.context,
            confirmed_findings=confirmed, potential_findings=potential, unverified_observations=[],
            policy_decisions=record.policy_decisions, approvals=record.approvals, plans=record.plans,
            executions=record.executions, test_results=record.verification_results, rollbacks=record.rollbacks,
            failed_operations=record.failed_operations, not_attempted=record.not_attempted,
            security_observations=security, limitations=limitations, llm_calls=[], tool_runs=record.tool_runs,
            injection_alerts=record.injection_alerts, patches=record.patches,
        )
        return _redact_report(report, record)
    except ValidationError as exc:
        locations = [".".join(str(part) for part in error.get("loc", ())) for error in exc.errors()]
        return {
            "run_id": record.run_id, "final_state": record.status.state.value,
            "degraded": True, "error_code": "REPORT_VALIDATION_FAILED", "locations": locations,
        }
    except ValueError:
        return {
            "run_id": record.run_id,
            "final_state": record.status.state.value,
            "degraded": True,
            "error_code": "REPORT_VALIDATION_FAILED",
            "locations": ["run_state"],
        }
