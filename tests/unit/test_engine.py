"""State-machine tests for the threaded orchestrator engine."""

from __future__ import annotations

import os
import threading

import pytest

import app.orchestrator.engine as engine_module
from app.audit.store import AuditStore
from app.orchestrator.engine import Engine, EngineError
from app.schemas import (
    ApprovalDecision,
    AuditEventType,
    FindingStatus,
    InjectionAlert,
    PlanStatus,
    PolicyDecision,
    PolicyStage,
    PolicyVerdict,
    RunState,
)
from tests.unit.engine_fakes import (
    FakeAnalyzer,
    FakeClock,
    FakeDiscovery,
    FakePlanner,
    FakeRepairer,
    FakeVerifier,
    make_finding,
    make_plan,
    make_request,
)


def _engine(
    tmp_path,
    *,
    plans=None,
    analyzer=None,
    repairer=None,
    discovery=None,
    policy_plan=None,
    policy_changes=None,
    repository_scanner=None,
    monotonic=None,
    approval_timeout_s=600.0,
):
    repo = str(tmp_path)
    repair = repairer or FakeRepairer()
    kwargs = {}
    if policy_plan is not None:
        kwargs["policy_plan"] = policy_plan
    if policy_changes is not None:
        kwargs["policy_changes"] = policy_changes
    if repository_scanner is not None:
        kwargs["repository_scanner"] = repository_scanner
    if monotonic is not None:
        kwargs["monotonic"] = monotonic
    engine = Engine(
        discovery or FakeDiscovery(repo),
        analyzer or FakeAnalyzer(),
        FakeVerifier(),
        FakePlanner(plans),
        repair,
        AuditStore(tmp_path / "audit.db"),
        approval_timeout_s=approval_timeout_s,
        **kwargs,
    )
    return engine, repair


def _wait_for_state(engine: Engine, run_id: str, state: RunState, timeout: float = 2.0) -> None:
    deadline = threading.Event()
    remaining = timeout
    while remaining > 0:
        if engine.get_status(run_id).state is state:
            return
        wait_slice = min(0.01, remaining)
        deadline.wait(wait_slice)
        remaining -= wait_slice
    assert engine.get_status(run_id).state is state


def _wait_done(engine: Engine, run_id: str) -> RunState:
    state = engine.wait(run_id, 3.0)
    assert state in {RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}
    return state


def _events(engine: Engine, run_id: str):
    return AuditStore(engine._audit_store._db_path).list_events(run_id)


def _decision(plan, verdict: PolicyVerdict, rule_hit: str = "TEST-RULE") -> PolicyDecision:
    return PolicyDecision(
        plan_id=plan.id,
        verdict=verdict,
        rule_hit=rule_hit,
        reason="test policy result",
        stage=PolicyStage.PLAN,
    )


def _allow_plan(plan, repo_path: str) -> PolicyDecision:
    return _decision(plan, PolicyVerdict.ALLOW, "R5-allow")


def _allow_changes(plan, changed_files: list[str], repo_path: str) -> PolicyDecision:
    return PolicyDecision(
        plan_id=plan.id,
        verdict=PolicyVerdict.ALLOW,
        rule_hit="R5-allow",
        reason="test patch result",
        stage=PolicyStage.PATCH,
    )


def test_happy_path_audits_transitions_and_succeeds(tmp_path) -> None:
    engine, _ = _engine(tmp_path)
    run_id = engine.start_run(make_request(str(tmp_path)))

    assert _wait_done(engine, run_id) is RunState.COMPLETED
    record = engine.get_run_record(run_id)
    transitions = [
        f"{event.payload['from_state']} -> {event.payload['to_state']}"
        for event in _events(engine, run_id)
        if "from_state" in event.payload and "to_state" in event.payload
    ]
    print("TRANSITIONS: " + " | ".join(transitions))
    assert transitions == [
        "IDLE -> INITIALIZING",
        "INITIALIZING -> REPOSITORY_DISCOVERY",
        "REPOSITORY_DISCOVERY -> ANALYZING",
        "ANALYZING -> VERIFYING_FINDINGS",
        "VERIFYING_FINDINGS -> PRIORITIZING",
        "PRIORITIZING -> PLANNING",
        "PLANNING -> POLICY",
        "POLICY -> APPLYING_FIX",
        "APPLYING_FIX -> TESTING",
        "TESTING -> POLICY",
        "POLICY -> COMPLETED",
    ]
    assert record.plan_statuses["plan-1"] is PlanStatus.SUCCEEDED
    assert record.executions[0].status is PlanStatus.SUCCEEDED


def test_block_policy_skips_worktree_and_completes(tmp_path) -> None:
    plan = make_plan()
    engine, repairer = _engine(
        tmp_path,
        plans=[plan],
        policy_plan=lambda candidate, repo: _decision(candidate, PolicyVerdict.BLOCK),
    )
    run_id = engine.start_run(make_request(str(tmp_path)))

    assert _wait_done(engine, run_id) is RunState.COMPLETED
    record = engine.get_run_record(run_id)
    assert record.plan_statuses[plan.id] is PlanStatus.BLOCKED
    assert repairer.prepare_calls == repairer.apply_calls == 0
    assert record.not_attempted


@pytest.mark.parametrize("decision", [ApprovalDecision.APPROVED, ApprovalDecision.DENIED])
def test_approval_decision_is_honored(tmp_path, decision: ApprovalDecision) -> None:
    plan = make_plan()
    engine, repairer = _engine(
        tmp_path,
        plans=[plan],
        policy_plan=lambda candidate, repo: _decision(candidate, PolicyVerdict.NEED_APPROVAL),
    )
    run_id = engine.start_run(make_request(str(tmp_path)))
    _wait_for_state(engine, run_id, RunState.WAITING_FOR_APPROVAL)

    approval = engine.approve(run_id, plan.id, decision, "reviewer")

    assert approval.decision is decision
    assert _wait_done(engine, run_id) is RunState.COMPLETED
    assert engine.get_run_record(run_id).approvals == [approval]
    if decision is ApprovalDecision.APPROVED:
        assert repairer.apply_calls == 1
    else:
        assert repairer.apply_calls == 0


def test_double_approval_nonwaiting_plan_and_unknown_run_raise(tmp_path) -> None:
    plan = make_plan()
    engine, _ = _engine(
        tmp_path,
        plans=[plan],
        policy_plan=lambda candidate, repo: _decision(candidate, PolicyVerdict.NEED_APPROVAL),
    )
    run_id = engine.start_run(make_request(str(tmp_path)))
    _wait_for_state(engine, run_id, RunState.WAITING_FOR_APPROVAL)
    engine.approve(run_id, plan.id, ApprovalDecision.DENIED, "reviewer")

    with pytest.raises(EngineError, match="already been decided"):
        engine.approve(run_id, plan.id, ApprovalDecision.APPROVED, "reviewer")
    with pytest.raises(EngineError, match="Unknown run"):
        engine.approve("run-missing", plan.id, ApprovalDecision.APPROVED, "reviewer")
    assert _wait_done(engine, run_id) is RunState.COMPLETED
    with pytest.raises(EngineError, match="not currently waiting"):
        engine.approve(run_id, "other-plan", ApprovalDecision.APPROVED, "reviewer")


def test_failed_tests_do_not_retry_and_rollback(tmp_path) -> None:
    engine, repairer = _engine(
        tmp_path,
        repairer=FakeRepairer(test_results=[False], rollback_success=True),
    )
    run_id = engine.start_run(make_request(str(tmp_path), max_retries=2))

    assert _wait_done(engine, run_id) is RunState.COMPLETED
    record = engine.get_run_record(run_id)
    event_types = [event.type for event in _events(engine, run_id)]
    assert repairer.test_calls == 1
    assert event_types.count(AuditEventType.RETRY_STARTED) == 0
    assert record.plan_statuses["plan-1"] is PlanStatus.FAILED_ROLLED_BACK
    assert record.executions[0].status is PlanStatus.FAILED_ROLLED_BACK
    assert event_types.index(AuditEventType.ROLLBACK_STARTED) < event_types.index(AuditEventType.ROLLBACK_COMPLETED)
    assert record.patches == []


def test_approval_expiry_records_denial_and_continues(tmp_path) -> None:
    plan = make_plan()
    engine, repairer = _engine(tmp_path, plans=[plan], policy_plan=lambda candidate, repo: _decision(candidate, PolicyVerdict.NEED_APPROVAL), approval_timeout_s=0.02)
    run_id = engine.start_run(make_request(str(tmp_path)))
    assert _wait_done(engine, run_id) is RunState.COMPLETED
    record = engine.get_run_record(run_id)
    expired = [event for event in _events(engine, run_id) if event.type is AuditEventType.APPROVAL_DENIED]
    assert expired and expired[0].payload["reason_code"] == "EXPIRED"
    assert record.plan_statuses[plan.id] is PlanStatus.NOT_ATTEMPTED
    assert repairer.apply_calls == 0


def test_approval_required_payload_and_export_patch_recorded(tmp_path) -> None:
    plan = make_plan()
    engine, _ = _engine(tmp_path, plans=[plan], policy_plan=lambda candidate, repo: _decision(candidate, PolicyVerdict.NEED_APPROVAL))
    run_id = engine.start_run(make_request(str(tmp_path)))
    _wait_for_state(engine, run_id, RunState.WAITING_FOR_APPROVAL)
    required = next(event for event in _events(engine, run_id) if event.type is AuditEventType.APPROVAL_REQUIRED)
    assert set(required.payload) == {"plan_id", "files", "file_count", "rule_hit", "reason"}
    engine.approve(run_id, plan.id, ApprovalDecision.APPROVED, "reviewer")
    assert _wait_done(engine, run_id) is RunState.COMPLETED
    assert len(engine.get_run_record(run_id).patches) == 1


def test_export_failure_retains_worktree_and_marks_attention(tmp_path) -> None:
    repairer = FakeRepairer()
    repairer.export_error = RuntimeError("sensitive export failure")
    engine, _ = _engine(tmp_path, repairer=repairer)
    run_id = engine.start_run(make_request(str(tmp_path)))
    assert _wait_done(engine, run_id) is RunState.COMPLETED
    record = engine.get_run_record(run_id)
    assert record.plan_statuses["plan-1"] is PlanStatus.REQUIRES_ATTENTION
    assert repairer.cleanup_calls == 0
    assert "sensitive export failure" not in " ".join(record.failed_operations)


def test_failed_rollback_fails_run_and_marks_attention(tmp_path) -> None:
    engine, repairer = _engine(
        tmp_path,
        repairer=FakeRepairer(test_results=[False], rollback_success=False),
    )
    run_id = engine.start_run(make_request(str(tmp_path)))

    assert _wait_done(engine, run_id) is RunState.FAILED
    assert engine.get_run_record(run_id).plan_statuses["plan-1"] is PlanStatus.REQUIRES_ATTENTION
    assert repairer.rollback_calls == 1


def test_stop_while_waiting_for_approval(tmp_path) -> None:
    plan = make_plan()
    engine, _ = _engine(
        tmp_path,
        plans=[plan],
        policy_plan=lambda candidate, repo: _decision(candidate, PolicyVerdict.NEED_APPROVAL),
    )
    run_id = engine.start_run(make_request(str(tmp_path)))
    _wait_for_state(engine, run_id, RunState.WAITING_FOR_APPROVAL)

    result = engine.request_stop(run_id)

    assert not result.confirmed
    assert _wait_done(engine, run_id) is RunState.STOPPED
    assert engine.request_stop(run_id).confirmed


def test_stop_during_test_rolls_back_and_confirms_stopped(tmp_path) -> None:
    started = threading.Event()
    repairer = FakeRepairer(
        test_results=[False],
        rollback_success=True,
        test_started=started,
        test_wait_for_stop=True,
    )
    engine, repairer = _engine(tmp_path, repairer=repairer)
    run_id = engine.start_run(make_request(str(tmp_path)))
    assert started.wait(2.0)

    first_result = engine.request_stop(run_id)

    assert not first_result.confirmed
    assert _wait_done(engine, run_id) is RunState.STOPPED
    assert repairer.stop_seen
    assert repairer.rollback_calls == repairer.cleanup_calls == 1
    assert engine.request_stop(run_id).confirmed


def test_same_repository_cannot_run_twice_but_can_run_again_after_completion(tmp_path) -> None:
    entered = threading.Event()
    release = threading.Event()
    repo = str(tmp_path)
    engine, _ = _engine(
        tmp_path,
        discovery=FakeDiscovery(repo, entered=entered, release=release),
    )
    first_id = engine.start_run(make_request(repo))
    assert entered.wait(2.0)

    with pytest.raises(EngineError, match="already active"):
        engine.start_run(make_request(os.path.join(repo, ".")))
    release.set()
    assert _wait_done(engine, first_id) is RunState.COMPLETED
    second_id = engine.start_run(make_request(repo))
    assert _wait_done(engine, second_id) is RunState.COMPLETED


def test_dirty_repository_is_rejected(tmp_path) -> None:
    engine, _ = _engine(tmp_path, repairer=FakeRepairer(dirty=True))
    run_id = engine.start_run(make_request(str(tmp_path)))

    assert _wait_done(engine, run_id) is RunState.FAILED
    assert engine.get_status(run_id).error.code == "DIRTY_REPOSITORY"
    assert AuditEventType.RUN_REJECTED_DIRTY_REPO in [event.type for event in _events(engine, run_id)]


def test_module_exception_fails_run_rolls_back_and_has_redacted_audit(tmp_path) -> None:
    repairer = FakeRepairer()
    repairer.apply_error = RuntimeError("sensitive traceback-like detail")
    engine, repairer = _engine(tmp_path, repairer=repairer)
    run_id = engine.start_run(make_request(str(tmp_path)))

    assert _wait_done(engine, run_id) is RunState.FAILED
    record = engine.get_run_record(run_id)
    assert repairer.rollback_calls == repairer.cleanup_calls == 1
    assert record.status.error.message == "A pipeline module failed."
    assert all(
        "sensitive traceback-like detail" not in str(event.payload)
        for event in _events(engine, run_id)
    )


def test_illegal_transition_is_audited_and_fails_run(tmp_path, monkeypatch) -> None:
    real_transition = engine_module.can_transition

    def forbid_planning_to_policy(source, destination):
        if source is RunState.PLANNING and destination is RunState.POLICY:
            return False
        return real_transition(source, destination)

    monkeypatch.setattr(engine_module, "can_transition", forbid_planning_to_policy)
    engine, _ = _engine(tmp_path)
    run_id = engine.start_run(make_request(str(tmp_path)))

    assert _wait_done(engine, run_id) is RunState.FAILED
    assert engine.get_status(run_id).error.code == "ILLEGAL_TRANSITION"
    assert AuditEventType.RUN_FAILED in [event.type for event in _events(engine, run_id)]


def test_blocking_injection_alert_is_recorded_as_blocked(tmp_path) -> None:
    plan = make_plan()
    alert = InjectionAlert(
        file="src/main.py",
        line=1,
        pattern_id="INJ-IGNORE-PREV",
        reason="Potential repository instruction pattern detected.",
        action="FLAGGED",
    )
    engine, repairer = _engine(
        tmp_path,
        plans=[plan],
        policy_plan=lambda candidate, repo: _decision(candidate, PolicyVerdict.BLOCK),
        repository_scanner=lambda ctx, repo: [alert],
    )
    run_id = engine.start_run(make_request(str(tmp_path)))

    assert _wait_done(engine, run_id) is RunState.COMPLETED
    record = engine.get_run_record(run_id)
    event_types = [event.type for event in _events(engine, run_id)]
    assert record.injection_alerts[0].action == "BLOCKED"
    assert AuditEventType.PROMPT_INJECTION_BLOCKED in event_types
    assert repairer.prepare_calls == 0


def test_no_confirmed_findings_completes_with_explanation(tmp_path) -> None:
    engine, _ = _engine(tmp_path, analyzer=FakeAnalyzer([make_finding(status=FindingStatus.POTENTIAL)]))
    run_id = engine.start_run(make_request(str(tmp_path)))

    assert _wait_done(engine, run_id) is RunState.COMPLETED
    record = engine.get_run_record(run_id)
    assert record.plans == []
    assert record.not_attempted


def test_run_deadline_fails_with_timeout_code(tmp_path) -> None:
    entered = threading.Event()
    release = threading.Event()
    clock = FakeClock()
    repo = str(tmp_path)
    engine, _ = _engine(
        tmp_path,
        discovery=FakeDiscovery(repo, entered=entered, release=release),
        monotonic=clock,
    )
    run_id = engine.start_run(make_request(repo, max_run_seconds=60))
    assert entered.wait(2.0)
    clock.value = 61.0
    release.set()

    assert _wait_done(engine, run_id) is RunState.FAILED
    assert engine.get_status(run_id).error.code == "RUN_TIMEOUT"
