"""Small HTTP-only Streamlit dashboard for the local JARVIS API."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, TypeVar

import requests
from pydantic import BaseModel, ValidationError

from app.schemas import (
    TERMINAL_STATES,
    ApprovalDecision,
    ApprovalRequest,
    AuditEvent,
    Finding,
    KillResult,
    PlanStatus,
    RunCreated,
    RunReport,
    RunRequest,
    RunState,
    RunStatus,
)

T = TypeVar("T", bound=BaseModel)
DEFAULT_API_URL = "http://127.0.0.1:8000"
REQUEST_TIMEOUT_SECONDS = 10
SAMPLE_DIR = Path(__file__).resolve().parents[1] / "samples"


def validate_response(model: type[T], response: Any) -> T:
    """Validate one API object, raising a concise error for UI display."""
    try:
        return model.model_validate(response)
    except ValidationError as exc:
        raise ValueError(f"API response did not match {model.__name__}.") from exc


def validate_events(response: Any) -> list[AuditEvent]:
    """Validate the event-list API response."""
    if not isinstance(response, list):
        raise TypeError("API response did not contain an event list.")
    return [validate_response(AuditEvent, item) for item in response]


def is_terminal(state: RunState) -> bool:
    return state in TERMINAL_STATES


def event_payload_summary(event: AuditEvent) -> str:
    """Render only short, non-content metadata from an audit event."""
    allowed = {"from_state", "to_state", "state", "plan_id", "verdict", "rule_hit", "reason_code", "attempt", "file_count", "success"}
    parts = [f"{key}={value}" for key, value in event.payload.items() if key in allowed]
    return "; ".join(parts)[:240]


def state_change_label(event: AuditEvent) -> str | None:
    old = event.payload.get("from_state")
    new = event.payload.get("to_state")
    if old is not None and new is not None:
        return f"state change {old} -> {new}"
    return None


def load_samples() -> tuple[RunStatus, list[AuditEvent], RunReport]:
    """Load canned, schema-validated sample responses."""
    status = validate_response(RunStatus, json.loads((SAMPLE_DIR / "status.json").read_text(encoding="utf-8")))
    events = validate_events(json.loads((SAMPLE_DIR / "events.json").read_text(encoding="utf-8")))
    report = validate_response(RunReport, json.loads((SAMPLE_DIR / "report.json").read_text(encoding="utf-8")))
    return status, events, report


def _request_json(method: str, url: str, *, body: dict[str, Any] | None = None, params: dict[str, Any] | None = None) -> Any:
    response = requests.request(method, url, json=body, params=params, timeout=REQUEST_TIMEOUT_SECONDS)
    response.raise_for_status()
    try:
        return response.json()
    except requests.exceptions.JSONDecodeError as exc:
        raise ValueError("API returned invalid JSON.") from exc


def _render_findings(st: Any, title: str, findings: list[Finding]) -> None:
    st.subheader(f"{title} ({len(findings)})")
    if not findings:
        st.caption("None recorded.")
        return
    st.markdown("| Severity | Tool / rule | Location | Finding |\n| --- | --- | --- | --- |")
    for finding in findings:
        message = finding.message.replace("|", "\\|").replace("\n", " ")
        st.markdown(
            f"| {finding.severity.value} | {finding.tool}/{finding.rule_id} | "
            f"`{finding.file}:{finding.line}` | {message} |"
        )


def _render_report(st: Any, report: RunReport) -> None:
    st.header(f"Run report · {report.final_state.value}")
    _render_findings(st, "Confirmed findings", report.confirmed_findings)
    _render_findings(st, "Potential findings", report.potential_findings)
    st.subheader("Plans")
    plan_status = {item.plan_id: item.status.value for item in report.executions}
    for plan in report.plans:
        st.markdown(f"**{plan.id} · {plan_status.get(plan.id, PlanStatus.PENDING.value)}** — {', '.join(plan.files)}")
    for title, values in (
        ("Policy decisions", report.policy_decisions),
        ("Approvals", report.approvals),
        ("Test results", report.test_results),
        ("Rollbacks", report.rollbacks),
        ("Injection alerts", report.injection_alerts),
        ("Tool runs", report.tool_runs),
    ):
        st.subheader(title)
        if values:
            for value in values:
                safe_value = value.model_dump(mode="json", exclude={"evidence", "output_excerpt", "command", "diff_path"})
                st.markdown(f"- {json.dumps(safe_value, ensure_ascii=False)[:500]}")
        else:
            st.caption("None recorded.")
    st.subheader("Limitations")
    for limitation in report.limitations:
        st.markdown(f"- {limitation}")
    if report.failed_operations:
        st.warning("The report contains failed operations.")
    if any("degrad" in item.casefold() for item in report.limitations):
        st.warning("This report is degraded; review its limitations.")


def _api_view(st: Any, base_url: str) -> None:
    st.title("JARVIS AI")
    st.caption(f"API: {base_url}")
    repo_path = st.text_input("Git repository root", placeholder="C:\\path\\to\\repository", help="Enter the root of a clean Git repository.")
    st.checkbox("No LLM in this build", value=False, disabled=True)
    if st.button("Start run", disabled=not repo_path.strip()):
        try:
            request = RunRequest(repo_path=repo_path, allow_llm=False)
            result = _request_json("POST", f"{base_url}/run", body=request.model_dump(mode="json"))
            run_id = validate_response(RunCreated, result).run_id
            st.session_state["jarvis_run_id"] = run_id
            st.session_state.pop("jarvis_report", None)
        except requests.RequestException:
            st.error(f"Cannot reach the API at {base_url}")
        except (ValueError, ValidationError) as exc:
            st.error(f"Could not start run: {exc}")

    run_id = st.session_state.get("jarvis_run_id")
    if not run_id:
        return
    try:
        status = validate_response(RunStatus, _request_json("GET", f"{base_url}/status/{run_id}"))
        events = validate_events(_request_json("GET", f"{base_url}/events/{run_id}"))
    except requests.RequestException:
        st.error(f"Cannot reach the API at {base_url}")
        return
    except ValueError as exc:
        st.error(str(exc))
        return

    st.subheader("Status")
    st.badge(status.state.value, color="green" if is_terminal(status.state) else "blue")
    st.markdown(f"**Attempt:** {status.attempt}")
    st.caption(f"Updated: {status.updated_at.isoformat()}")
    if status.error:
        st.error(f"{status.error.code}: {status.error.message}")
    st.subheader("Timeline")
    for event in events:
        label = state_change_label(event) or event.type.value
        summary = event_payload_summary(event)
        st.markdown(f"**{event.seq} · {event.timestamp.isoformat()} · {label}**" + (f" — {summary}" if summary else ""))

    current_plan = status.current_plan_id
    approval_event = next((event for event in reversed(events) if event.type.value == "APPROVAL_REQUIRED"), None)
    if status.state is RunState.WAITING_FOR_APPROVAL and current_plan and approval_event:
        st.subheader("Approval required")
        payload = approval_event.payload
        st.markdown(f"**Plan:** {current_plan}")
        st.markdown(f"**Files:** {payload.get('files', 'Not provided')} ({payload.get('file_count', '?')} files)")
        st.markdown(f"**Policy:** {payload.get('rule_hit', 'unknown')} — {payload.get('reason', 'Review the plan before deciding.')}")
        comment = st.text_input("Comment", key="approval_comment")
        col_approve, col_deny = st.columns(2)
        for column, label, decision in ((col_approve, "Approve", ApprovalDecision.APPROVED), (col_deny, "Deny", ApprovalDecision.DENIED)):
            if column.button(label):
                approval = ApprovalRequest(plan_id=current_plan, decision=decision, decided_by="dashboard-user", comment=comment)
                try:
                    answer = _request_json("POST", f"{base_url}/approve/{run_id}", body=approval.model_dump(mode="json"))
                    if not isinstance(answer, dict) or type(answer.get("accepted")) is not bool:
                        st.error("API response did not match the approval response shape.")
                    elif answer["accepted"]:
                        st.success("Decision accepted.")
                    else:
                        st.info("Decision was not accepted; refresh the run status.")
                except requests.RequestException:
                    st.error(f"Cannot reach the API at {base_url}")
                except (ValueError, AttributeError) as exc:
                    st.error(f"Invalid API response: {exc}")

    if not is_terminal(status.state) and st.button("Stop run"):
        try:
            response = _request_json("POST", f"{base_url}/kill/{run_id}")
            kill_result = validate_response(KillResult, response)
            st.info(f"Stop confirmed: {kill_result.confirmed} ({kill_result.state.value})")
        except requests.RequestException:
            st.error(f"Cannot reach the API at {base_url}")
        except ValueError as exc:
            st.error(str(exc))

    if is_terminal(status.state):
        report = st.session_state.get("jarvis_report")
        if report is None:
            for attempt in range(6):
                try:
                    report = validate_response(RunReport, _request_json("GET", f"{base_url}/report/{run_id}"))
                    st.session_state["jarvis_report"] = report
                    break
                except requests.HTTPError as exc:
                    if exc.response is None or exc.response.status_code != 409 or attempt == 5:
                        st.warning("The report is not ready yet.")
                        break
                    import time

                    time.sleep(2)
                except requests.RequestException:
                    st.error(f"Cannot reach the API at {base_url}")
                    break
                except ValueError as exc:
                    st.error(str(exc))
                    break
        if report is not None:
            _render_report(st, report)


def main() -> None:
    import streamlit as st

    st.set_page_config(page_title="JARVIS AI", layout="wide")
    base_url = os.environ.get("JARVIS_API_URL", DEFAULT_API_URL).rstrip("/")
    sample_mode = st.sidebar.checkbox("SAMPLE DATA", value=False)
    if sample_mode:
        try:
            status, events, report = load_samples()
            st.title("JARVIS AI · Sample data")
            st.caption("Canned schema-validated examples; no API request is made.")
            st.subheader("Status")
            st.markdown(f"### {status.state.value} · attempt {status.attempt}")
            st.subheader("Timeline")
            for event in events:
                st.markdown(f"**{event.seq} · {event.timestamp.isoformat()} · {state_change_label(event) or event.type.value}**")
            _render_report(st, report)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            st.error(f"Sample data could not be loaded: {exc}")
        return

    @st.fragment(run_every=2)
    def live_run_view() -> None:
        try:
            _api_view(st, base_url)
        except requests.RequestException:
            st.error(f"Cannot reach the API at {base_url}")

    live_run_view()


if __name__ == "__main__":
    main()
