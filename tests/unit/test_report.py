from __future__ import annotations

from datetime import UTC, datetime

from app.orchestrator.engine import RunRecord
from app.orchestrator.report import build_report
from app.schemas import RunRequest, RunState, RunStatus


def _record(tmp_path):
    now = datetime.now(UTC)
    request = RunRequest(repo_path=str(tmp_path))
    status = RunStatus(run_id="run-report", state=RunState.COMPLETED, updated_at=now)
    return RunRecord(run_id="run-report", repo_path=str(tmp_path), request=request,
                     started_at=now, finished_at=now, status=status)


def test_build_report_contains_required_limitations(tmp_path) -> None:
    report = build_report(_record(tmp_path))
    assert report.run_id == "run-report"
    assert report.final_state is RunState.COMPLETED
    assert len(report.limitations) >= 7
    assert "No LLM is used in this build (allow_llm is ignored)." in report.limitations
    assert "Bandit findings are reported but not auto-fixed." in report.limitations
    assert report.patches == []


def test_build_report_redacts_machine_paths_from_all_string_fields(tmp_path) -> None:
    record = _record(tmp_path / "demo-repo")
    report = build_report(record)
    serialized = report.model_dump_json()
    assert report.repo_path == "<DEMO_REPO>"
    for forbidden in ("C:\\\\", "C:/", "Users", "AppData"):
        assert forbidden not in serialized


def test_degraded_report_has_only_redacted_validation_locations(tmp_path, monkeypatch) -> None:
    from pydantic import ValidationError

    import app.orchestrator.report as report_module

    def fail(**kwargs):
        raise ValidationError.from_exception_data("RunReport", [{"type": "missing", "loc": ("confirmed_findings",), "input": "secret value"}])

    monkeypatch.setattr(report_module, "RunReport", fail)
    data = report_module.build_report(_record(tmp_path))
    assert data == {
        "run_id": "run-report", "final_state": "COMPLETED", "degraded": True,
        "error_code": "REPORT_VALIDATION_FAILED", "locations": ["confirmed_findings"],
    }
    assert "secret value" not in str(data)
