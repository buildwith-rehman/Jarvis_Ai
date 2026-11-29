from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from app.dashboard import (
    SAMPLE_DIR,
    event_payload_summary,
    is_terminal,
    load_samples,
    state_change_label,
    validate_events,
    validate_response,
)
from app.schemas import AuditEvent, AuditEventType, RunState, RunStatus

ROOT = Path(__file__).resolve().parents[2]


def test_schema_validation_helpers_accept_real_models() -> None:
    status, events, report = load_samples()
    assert status.state is RunState.COMPLETED
    assert len(events) == 3
    assert report.final_state is RunState.COMPLETED
    assert validate_response(RunStatus, status.model_dump()) == status
    assert validate_events([event.model_dump(mode="json") for event in events]) == events


def test_response_mismatch_has_a_safe_message() -> None:
    with pytest.raises(ValueError, match="did not match RunStatus"):
        validate_response(RunStatus, {"unexpected": True})


def test_event_summary_does_not_show_unapproved_payload_values() -> None:
    event = AuditEvent(
        run_id="r1",
        seq=1,
        type=AuditEventType.POLICY_DECISION,
        timestamp="2026-11-29T00:00:00Z",
        payload={"plan_id": "pkg", "verdict": "ALLOW", "reason_code": "SAFE", "files": "pkg/a.py", "message": "not rendered"},
    )
    summary = event_payload_summary(event)
    assert "plan_id=pkg" in summary
    assert "message" not in summary
    assert "pkg/a.py" not in summary


def test_state_helpers() -> None:
    assert is_terminal(RunState.COMPLETED)
    assert not is_terminal(RunState.TESTING)
    event = AuditEvent(
        run_id="r1", seq=0, type=AuditEventType.OBSERVATION_RECORDED,
        timestamp="2026-11-29T00:00:00Z", payload={"from_state": "POLICY", "to_state": "TESTING"},
    )
    assert state_change_label(event) == "state change POLICY -> TESTING"


def test_sample_generator_and_all_sample_json_validate() -> None:
    result = subprocess.run([sys.executable, "samples/make_samples.py"], cwd=ROOT, capture_output=True, text=True, check=True)
    assert "Wrote samples/report.json" in result.stdout
    status, events, report = load_samples()
    assert status.run_id == events[0].run_id == report.run_id
    assert json.loads((SAMPLE_DIR / "report.json").read_text(encoding="utf-8"))["final_state"] == "COMPLETED"


def test_dashboard_parses_without_running_streamlit() -> None:
    source = (ROOT / "app/dashboard.py").read_text(encoding="utf-8")
    ast.parse(source)


def test_dashboard_apptest_smoke() -> None:
    app = AppTest.from_file(str(ROOT / "app/dashboard.py"), default_timeout=5)
    app.run()
    assert any(item.value == "JARVIS AI" for item in app.title)

