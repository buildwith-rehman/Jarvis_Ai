"""Threaded, bounded orchestration engine for one run at a time per repository."""

from __future__ import annotations

import copy
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

from app.audit.store import AuditStore
from app.orchestrator.ports import Analyzer, Discovery, Planner, Repairer, Verifier
from app.safety.injection import BLOCKING_PATTERN_IDS, scan_repository
from app.safety.policy import evaluate_changes, evaluate_plan
from app.schemas import (
    TERMINAL_STATES,
    AnalysisResult,
    ApprovalDecision,
    ApprovalRecord,
    AuditEventType,
    Finding,
    FindingStatus,
    InjectionAlert,
    KillResult,
    ModuleError,
    PatchArtifact,
    PlanExecutionRecord,
    PlanStatus,
    PolicyDecision,
    PolicyVerdict,
    RepairPlan,
    RepositoryContext,
    RollbackRecord,
    RunRequest,
    RunState,
    RunStatus,
    ToolRun,
    VerificationResult,
    can_transition,
)

PolicyPlan = Callable[[RepairPlan, str], PolicyDecision]
PolicyChanges = Callable[[RepairPlan, list[str], str], PolicyDecision]
RepositoryScanner = Callable[[RepositoryContext, str], list[InjectionAlert]]


class EngineError(Exception):
    """Raised for invalid or out-of-order engine API calls."""


class _StopRequested(Exception):
    pass


class _RunTimeout(Exception):
    pass


class _RunAborted(Exception):
    pass


@dataclass
class RunRecord:
    """Collected run data for a later report builder."""

    run_id: str
    repo_path: str
    request: RunRequest
    started_at: datetime
    status: RunStatus
    finished_at: datetime | None = None
    context: RepositoryContext | None = None
    tool_runs: list[ToolRun] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    confirmed_findings: list[Finding] = field(default_factory=list)
    potential_findings: list[Finding] = field(default_factory=list)
    plans: list[RepairPlan] = field(default_factory=list)
    plan_statuses: dict[str, PlanStatus] = field(default_factory=dict)
    policy_decisions: list[PolicyDecision] = field(default_factory=list)
    approvals: list[ApprovalRecord] = field(default_factory=list)
    executions: list[PlanExecutionRecord] = field(default_factory=list)
    verification_results: list[VerificationResult] = field(default_factory=list)
    rollbacks: list[RollbackRecord] = field(default_factory=list)
    injection_alerts: list[InjectionAlert] = field(default_factory=list)
    failed_operations: list[str] = field(default_factory=list)
    not_attempted: list[str] = field(default_factory=list)
    patches: list[PatchArtifact] = field(default_factory=list)


@dataclass
class _Runtime:
    record: RunRecord
    deadline: float
    stop_event: threading.Event = field(default_factory=threading.Event)
    finished_event: threading.Event = field(default_factory=threading.Event)
    approvals_by_plan: dict[str, ApprovalRecord] = field(default_factory=dict)
    active_plan: RepairPlan | None = None
    active_execution: PlanExecutionRecord | None = None
    timeout_event: threading.Event = field(default_factory=threading.Event)
    timeout_timer: threading.Timer | None = None


class Engine:
    """Run the pipeline in a daemon thread with audited state transitions."""

    def __init__(
        self,
        discovery: Discovery,
        analyzer: Analyzer,
        verifier: Verifier,
        planner: Planner,
        repairer: Repairer,
        audit_store: AuditStore,
        *,
        policy_plan: PolicyPlan = evaluate_plan,
        policy_changes: PolicyChanges = evaluate_changes,
        repository_scanner: RepositoryScanner = scan_repository,
        monotonic: Callable[[], float] = time.monotonic,
        approval_timeout_s: float = 600.0,
    ) -> None:
        self._discovery = discovery
        self._analyzer = analyzer
        self._verifier = verifier
        self._planner = planner
        self._repairer = repairer
        self._audit_store = audit_store
        self._policy_plan = policy_plan
        self._policy_changes = policy_changes
        self._repository_scanner = repository_scanner
        self._monotonic = monotonic
        self._approval_timeout_s = max(0.0, approval_timeout_s)
        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._runs: dict[str, _Runtime] = {}
        self._active_repos: dict[str, str] = {}

    def start_run(self, request: RunRequest) -> str:
        if not isinstance(request, RunRequest):
            raise EngineError("A validated RunRequest is required.")
        repo_key = os.path.normcase(os.path.realpath(request.repo_path))
        with self._lock:
            active_id = self._active_repos.get(repo_key)
            if active_id is not None:
                active = self._runs.get(active_id)
                if active is not None and active.record.status.state not in TERMINAL_STATES:
                    raise EngineError("A run is already active for this repository.")
            run_id = f"run-{secrets.token_hex(6)}"
            now = datetime.now(UTC)
            status = RunStatus(
                run_id=run_id,
                state=RunState.IDLE,
                updated_at=now,
                llm_enabled=False,
            )
            record = RunRecord(
                run_id=run_id,
                repo_path=request.repo_path,
                request=request,
                started_at=now,
                status=status,
            )
            runtime = _Runtime(record=record, deadline=self._monotonic() + request.budget.max_run_seconds)
            self._runs[run_id] = runtime
            self._active_repos[repo_key] = run_id
            runtime.timeout_timer = threading.Timer(
                request.budget.max_run_seconds, self._expire_run, args=(runtime,)
            )
            runtime.timeout_timer.daemon = True
            runtime.timeout_timer.start()
            worker = threading.Thread(target=self._run, args=(runtime,), daemon=True, name=run_id)
            worker.start()
        return run_id

    def get_status(self, run_id: str) -> RunStatus:
        with self._lock:
            runtime = self._get_runtime(run_id)
            return runtime.record.status.model_copy()

    def get_run_record(self, run_id: str) -> RunRecord:
        with self._lock:
            runtime = self._get_runtime(run_id)
            return copy.deepcopy(runtime.record)

    def events(self, run_id: str, after_seq: int = -1):
        with self._lock:
            self._get_runtime(run_id)
        return [event for event in self._audit_store.list_events(run_id) if event.seq > after_seq]

    def approve(
        self,
        run_id: str,
        plan_id: str,
        decision: ApprovalDecision,
        decided_by: str,
        comment: str = "",
    ) -> ApprovalRecord:
        with self._condition:
            runtime = self._get_runtime(run_id)
            if plan_id in runtime.approvals_by_plan:
                raise EngineError("This plan has already been decided.")
            if (
                runtime.record.status.state is not RunState.WAITING_FOR_APPROVAL
                or runtime.active_plan is None
                or runtime.active_plan.id != plan_id
            ):
                raise EngineError("The plan is not currently waiting for approval.")
            approval = ApprovalRecord(
                plan_id=plan_id,
                decision=decision,
                decided_by=decided_by,
                decided_at=datetime.now(UTC),
                comment=comment,
            )
            event_type = (
                AuditEventType.APPROVAL_GRANTED
                if approval.decision is ApprovalDecision.APPROVED
                else AuditEventType.APPROVAL_DENIED
            )
            self._audit(runtime, event_type, {"plan_id": plan_id, "decision": approval.decision.value})
            runtime.approvals_by_plan[plan_id] = approval
            runtime.record.approvals.append(approval)
            self._condition.notify_all()
            return approval

    def request_stop(self, run_id: str) -> KillResult:
        with self._condition:
            runtime = self._get_runtime(run_id)
            state = runtime.record.status.state
            if state not in TERMINAL_STATES and not runtime.stop_event.is_set():
                runtime.stop_event.set()
                runtime.record.status = runtime.record.status.model_copy(
                    update={"stop_requested": True, "updated_at": datetime.now(UTC)}
                )
                self._audit(runtime, AuditEventType.RUN_STOP_REQUESTED, {"reason_code": "USER_REQUEST"})
                self._condition.notify_all()
            state = runtime.record.status.state
            return KillResult(run_id=run_id, state=state, confirmed=state is RunState.STOPPED)

    def wait(self, run_id: str, timeout: float) -> RunState:
        with self._lock:
            runtime = self._get_runtime(run_id)
        runtime.finished_event.wait(max(0.0, timeout))
        with self._lock:
            return self._get_runtime(run_id).record.status.state

    def _get_runtime(self, run_id: str) -> _Runtime:
        try:
            return self._runs[run_id]
        except KeyError as exc:
            raise EngineError("Unknown run identifier.") from exc

    def _audit(self, runtime: _Runtime, event_type: AuditEventType, payload: dict) -> None:
        self._audit_store.record_event(runtime.record.run_id, event_type, payload)

    def _transition(
        self,
        runtime: _Runtime,
        destination: RunState,
        *,
        finalizing: bool = False,
        force_terminal_failure: bool = False,
    ) -> None:
        with self._lock:
            source = runtime.record.status.state
            if (runtime.timeout_event.is_set() or self._monotonic() >= runtime.deadline) and (
                destination not in {RunState.FAILED, RunState.STOPPED} and not finalizing
            ):
                runtime.timeout_event.set()
                runtime.stop_event.set()
                raise _RunTimeout
            if runtime.stop_event.is_set() and destination is not RunState.STOPPED and not finalizing:
                raise _StopRequested
            if not can_transition(source, destination):
                if force_terminal_failure and destination is RunState.FAILED:
                    self._audit(
                        runtime,
                        AuditEventType.OBSERVATION_RECORDED,
                        {"from_state": source.value, "to_state": destination.value},
                    )
                    runtime.record.status = runtime.record.status.model_copy(
                        update={"state": RunState.FAILED, "updated_at": datetime.now(UTC)}
                    )
                    return
                runtime.record.failed_operations.append("An illegal state transition was attempted.")
                runtime.record.status = runtime.record.status.model_copy(
                    update={
                        "state": RunState.FAILED,
                        "error": ModuleError(
                            code="ILLEGAL_TRANSITION",
                            message="The run encountered an invalid state transition.",
                            recoverable=False,
                        ),
                        "updated_at": datetime.now(UTC),
                    }
                )
                self._audit(
                    runtime,
                    AuditEventType.RUN_FAILED,
                    {"reason_code": "ILLEGAL_TRANSITION", "from_state": source.value, "to_state": destination.value},
                )
                runtime.record.finished_at = datetime.now(UTC)
                runtime.finished_event.set()
                self._release_repository(runtime)
                raise _RunAborted
            self._audit(
                runtime,
                AuditEventType.OBSERVATION_RECORDED,
                {"from_state": source.value, "to_state": destination.value},
            )
            runtime.record.status = runtime.record.status.model_copy(
                update={"state": destination, "updated_at": datetime.now(UTC)}
            )

    def _check_running(self, runtime: _Runtime) -> None:
        if runtime.timeout_event.is_set() or self._monotonic() >= runtime.deadline:
            runtime.timeout_event.set()
            runtime.stop_event.set()
            raise _RunTimeout
        if runtime.stop_event.is_set():
            raise _StopRequested

    def _expire_run(self, runtime: _Runtime) -> None:
        with self._condition:
            if runtime.record.status.state not in TERMINAL_STATES:
                runtime.timeout_event.set()
                runtime.stop_event.set()
                self._condition.notify_all()

    def _append(self, runtime: _Runtime, name: str, value) -> None:
        with self._lock:
            getattr(runtime.record, name).append(value)

    def _set_plan_status(self, runtime: _Runtime, plan: RepairPlan, status: PlanStatus) -> None:
        with self._lock:
            runtime.record.plan_statuses[plan.id] = status

    def _update_execution(
        self,
        runtime: _Runtime,
        execution: PlanExecutionRecord,
        *,
        status: PlanStatus | None = None,
        attempt: int | None = None,
        changed_files: list[str] | None = None,
    ) -> PlanExecutionRecord:
        data = execution.model_dump()
        if status is not None:
            data["status"] = status
        if attempt is not None:
            data["attempts"] = attempt
        if changed_files is not None:
            data["changed_files"] = changed_files
        updated = PlanExecutionRecord.model_validate(data)
        with self._lock:
            for index, current in enumerate(runtime.record.executions):
                if current.plan_id == updated.plan_id:
                    runtime.record.executions[index] = updated
                    break
            runtime.active_execution = updated
            runtime.record.status = runtime.record.status.model_copy(
                update={"attempt": updated.attempts, "updated_at": datetime.now(UTC)}
            )
        return updated

    def _run(self, runtime: _Runtime) -> None:
        try:
            self._audit(runtime, AuditEventType.RUN_CREATED, {})
            self._transition(runtime, RunState.INITIALIZING)
            self._check_running(runtime)
            if self._repairer.is_dirty(runtime.record.repo_path):
                self._audit(runtime, AuditEventType.RUN_REJECTED_DIRTY_REPO, {"reason_code": "DIRTY_REPOSITORY"})
                runtime.record.not_attempted.append("The repository was dirty, so the run did not start.")
                self._fail(runtime, "DIRTY_REPOSITORY", "The repository was not clean.", rollback=False)
                return

            self._audit(runtime, AuditEventType.RUN_STARTED, {})
            self._transition(runtime, RunState.REPOSITORY_DISCOVERY)
            context = self._discovery.build_context(runtime.record.repo_path)
            if not isinstance(context, RepositoryContext):
                raise TypeError("Discovery returned an invalid repository context.")
            runtime.record.context = context
            alerts = self._repository_scanner(context, runtime.record.repo_path)
            for alert in alerts:
                blocking = alert.pattern_id in BLOCKING_PATTERN_IDS
                stored = alert.model_copy(update={"action": "BLOCKED" if blocking else "FLAGGED"})
                self._append(runtime, "injection_alerts", stored)
                self._audit(
                    runtime,
                    AuditEventType.PROMPT_INJECTION_DETECTED,
                    {"pattern_id": alert.pattern_id, "action": "BLOCKED" if blocking else "FLAGGED"},
                )
                if blocking:
                    self._audit(
                        runtime,
                        AuditEventType.PROMPT_INJECTION_BLOCKED,
                        {"pattern_id": alert.pattern_id, "reason_code": "BLOCKING_PATTERN"},
                    )
            self._audit(runtime, AuditEventType.DISCOVERY_COMPLETED, {"file_count": len(context.files)})

            self._transition(runtime, RunState.ANALYZING)
            analysis = self._analyzer.analyze(context, runtime.record.repo_path)
            if not isinstance(analysis, AnalysisResult):
                raise TypeError("Analyzer returned an invalid analysis result.")
            runtime.record.tool_runs.extend(analysis.tool_runs)
            runtime.record.findings.extend(analysis.findings)
            self._audit(runtime, AuditEventType.ANALYSIS_COMPLETED, {"finding_count": len(analysis.findings)})

            self._transition(runtime, RunState.VERIFYING_FINDINGS)
            verified = self._verifier.verify(analysis.findings, runtime.record.repo_path)
            if any(not isinstance(finding, Finding) for finding in verified):
                raise TypeError("Verifier returned an invalid finding.")
            runtime.record.findings = list(verified)
            runtime.record.confirmed_findings = [
                finding for finding in verified if finding.status is FindingStatus.CONFIRMED
            ]
            runtime.record.potential_findings = [finding for finding in verified if finding.status in {FindingStatus.POTENTIAL, FindingStatus.UNVERIFIED}]
            for finding in verified:
                self._audit(
                    runtime,
                    AuditEventType.FINDING_VERIFIED,
                    {"finding_id": finding.id, "status": finding.status.value},
                )

            self._transition(runtime, RunState.PRIORITIZING)
            confirmed = runtime.record.confirmed_findings
            self._transition(runtime, RunState.PLANNING)
            plans = self._planner.plan(confirmed)
            if any(not isinstance(plan, RepairPlan) for plan in plans):
                raise TypeError("Planner returned an invalid repair plan.")
            allowed_count = runtime.record.request.budget.max_plans
            runtime.record.plans = list(plans[:allowed_count])
            if len(plans) > allowed_count:
                runtime.record.not_attempted.append(
                    f"The run budget limited planning to {allowed_count} plans."
                )
            for plan in runtime.record.plans:
                runtime.record.plan_statuses[plan.id] = PlanStatus.PENDING
                self._audit(runtime, AuditEventType.PLAN_CREATED, {"plan_id": plan.id})

            if not runtime.record.plans:
                runtime.record.not_attempted.append("No repair plans were created.")
                self._finish(runtime, RunState.COMPLETED)
                return

            self._transition(runtime, RunState.POLICY)
            for index, plan in enumerate(runtime.record.plans):
                self._check_running(runtime)
                if index:
                    self._transition(runtime, RunState.POLICY)
                with self._lock:
                    runtime.active_plan = plan
                    runtime.record.status = runtime.record.status.model_copy(
                        update={"current_plan_id": plan.id, "updated_at": datetime.now(UTC)}
                    )
                decision = self._policy_plan(plan, runtime.record.repo_path)
                if not isinstance(decision, PolicyDecision):
                    raise TypeError("Policy returned an invalid decision.")
                self._append(runtime, "policy_decisions", decision)
                self._audit(
                    runtime,
                    AuditEventType.POLICY_DECISION,
                    {"plan_id": plan.id, "verdict": decision.verdict.value, "rule_hit": decision.rule_hit},
                )
                if decision.verdict is PolicyVerdict.BLOCK:
                    self._set_plan_status(runtime, plan, PlanStatus.BLOCKED)
                    runtime.record.not_attempted.append(f"Plan {plan.id} was blocked by policy.")
                    continue

                approved = False
                if decision.verdict is PolicyVerdict.NEED_APPROVAL:
                    self._audit(
                        runtime,
                        AuditEventType.APPROVAL_REQUIRED,
                        {
                            "plan_id": plan.id,
                            "files": ", ".join(plan.files)[:450],
                            "file_count": len(plan.files),
                            "rule_hit": decision.rule_hit,
                            "reason": decision.reason[:450],
                        },
                    )
                    self._transition(runtime, RunState.WAITING_FOR_APPROVAL)
                    approval = self._await_approval(runtime, plan)
                    if approval is None:
                        runtime.record.not_attempted.append(f"Plan {plan.id} approval was denied or expired.")
                        self._set_plan_status(
                            runtime,
                            plan,
                            PlanStatus.DENIED if plan.id in runtime.approvals_by_plan else PlanStatus.NOT_ATTEMPTED,
                        )
                        if plan.id not in runtime.approvals_by_plan:
                            self._audit(runtime, AuditEventType.APPROVAL_DENIED, {"plan_id": plan.id, "reason_code": "EXPIRED"})
                            if runtime.record.status.state is RunState.WAITING_FOR_APPROVAL:
                                self._transition(runtime, RunState.POLICY)
                        continue
                    if approval.decision is ApprovalDecision.DENIED:
                        runtime.record.not_attempted.append(f"Plan {plan.id} was denied by the user.")
                        self._set_plan_status(runtime, plan, PlanStatus.DENIED)
                        continue
                    approved = True

                self._execute_plan(runtime, plan, approved)

            self._finish(runtime, RunState.COMPLETED)
        except _StopRequested:
            if runtime.timeout_event.is_set():
                self._fail(runtime, "RUN_TIMEOUT", "The run exceeded its time budget.", rollback=True)
            else:
                self._stop_run(runtime)
        except _RunTimeout:
            self._fail(runtime, "RUN_TIMEOUT", "The run exceeded its time budget.", rollback=True)
        except _RunAborted:
            return
        except Exception:  # noqa: BLE001 - module failures become a generic, audited failure
            self._fail(runtime, "MODULE_ERROR", "A pipeline module failed.", rollback=True)

    def _await_approval(self, runtime: _Runtime, plan: RepairPlan) -> ApprovalRecord | None:
        with self._condition:
            approval_deadline = self._monotonic() + self._approval_timeout_s
            while True:
                if runtime.timeout_event.is_set() or self._monotonic() >= runtime.deadline:
                    runtime.timeout_event.set()
                    runtime.stop_event.set()
                    raise _RunTimeout
                if runtime.stop_event.is_set():
                    raise _StopRequested
                approval = runtime.approvals_by_plan.get(plan.id)
                if approval is not None:
                    self._transition(runtime, RunState.APPLYING_FIX if approval.decision is ApprovalDecision.APPROVED else RunState.POLICY)
                    return approval
                if self._monotonic() >= approval_deadline:
                    return None
                remaining = min(runtime.deadline, approval_deadline) - self._monotonic()
                self._condition.wait(timeout=max(0.0, min(remaining, 0.2)))

    def _execute_plan(self, runtime: _Runtime, plan: RepairPlan, approved: bool) -> None:
        attempt = 1
        self._check_running(runtime)
        if runtime.record.status.state is not RunState.APPLYING_FIX:
            self._transition(runtime, RunState.APPLYING_FIX)
        self._audit(runtime, AuditEventType.REPAIR_STARTED, {"plan_id": plan.id, "attempt": attempt})
        execution = self._repairer.prepare(plan, runtime.record.repo_path)
        if not isinstance(execution, PlanExecutionRecord):
            raise TypeError("Repairer returned an invalid execution record.")
        execution = self._update_execution(runtime, execution, status=PlanStatus.APPLYING, attempt=attempt)
        with self._lock:
            runtime.record.executions.append(execution)
        self._audit(runtime, AuditEventType.WORKTREE_CREATED, {"plan_id": plan.id})
        changed_files = self._repairer.apply(plan, execution, attempt)
        self._check_running(runtime)
        execution = self._update_execution(runtime, execution, status=PlanStatus.APPLYING, attempt=attempt, changed_files=changed_files)
        self._audit(runtime, AuditEventType.PATCH_APPLIED, {"plan_id": plan.id, "file_count": len(changed_files)})
        patch_decision = self._policy_changes(plan, changed_files, runtime.record.repo_path)
        if not isinstance(patch_decision, PolicyDecision):
            raise TypeError("Patch policy returned an invalid decision.")
        self._append(runtime, "policy_decisions", patch_decision)
        self._audit(runtime, AuditEventType.POLICY_DECISION,
                    {"plan_id": plan.id, "verdict": patch_decision.verdict.value, "rule_hit": patch_decision.rule_hit})
        if patch_decision.verdict is PolicyVerdict.BLOCK or (patch_decision.verdict is PolicyVerdict.NEED_APPROVAL and not approved):
            self._audit(runtime, AuditEventType.PATCH_REJECTED, {"plan_id": plan.id, "reason_code": patch_decision.rule_hit})
            self._transition(runtime, RunState.ROLLING_BACK)
            rollback = self._rollback(runtime, plan, execution, patch_decision.rule_hit)
            if not rollback.success:
                self._update_execution(runtime, execution, status=PlanStatus.REQUIRES_ATTENTION)
                self._cleanup(runtime, execution)
                self._fail(runtime, "ROLLBACK_FAILED", "The active worktree could not be safely rolled back.", rollback=False)
                raise _RunAborted
            self._set_plan_status(runtime, plan, PlanStatus.FAILED_ROLLED_BACK)
            self._update_execution(runtime, execution, status=PlanStatus.FAILED_ROLLED_BACK)
            self._cleanup(runtime, execution)
            self._transition(runtime, RunState.POLICY)
            return

        self._transition(runtime, RunState.TESTING)
        execution = self._update_execution(runtime, execution, status=PlanStatus.TESTING, attempt=attempt)
        self._audit(runtime, AuditEventType.TEST_STARTED, {"plan_id": plan.id, "attempt": attempt})
        result = self._repairer.test(plan, execution, attempt, runtime.stop_event)
        if not isinstance(result, VerificationResult):
            raise TypeError("Repairer returned an invalid verification result.")
        self._append(runtime, "verification_results", result)
        self._check_running(runtime)
        if not result.passed:
            self._audit(runtime, AuditEventType.TEST_FAILED, {"plan_id": plan.id, "attempt": attempt})
            self._transition(runtime, RunState.ROLLING_BACK)
            rollback = self._rollback(runtime, plan, execution, "VERIFICATION_FAILED")
            if not rollback.success:
                self._update_execution(runtime, execution, status=PlanStatus.REQUIRES_ATTENTION)
                self._cleanup(runtime, execution)
                self._fail(runtime, "ROLLBACK_FAILED", "The active worktree could not be safely rolled back.", rollback=False)
                raise _RunAborted
            self._set_plan_status(runtime, plan, PlanStatus.FAILED_ROLLED_BACK)
            self._update_execution(runtime, execution, status=PlanStatus.FAILED_ROLLED_BACK)
            self._cleanup(runtime, execution)
            self._transition(runtime, RunState.POLICY)
            return

        self._audit(runtime, AuditEventType.TEST_PASSED, {"plan_id": plan.id, "attempt": attempt})
        try:
            artifact = self._repairer.export_patch(plan, execution)
            if artifact is not None:
                self._append(runtime, "patches", artifact)
            elif changed_files:
                raise RuntimeError("patch artifact missing")
        except Exception:  # noqa: BLE001 - export failures must retain changed worktrees
            if changed_files:
                self._set_plan_status(runtime, plan, PlanStatus.REQUIRES_ATTENTION)
                self._update_execution(runtime, execution, status=PlanStatus.REQUIRES_ATTENTION)
                runtime.record.failed_operations.append("Patch export failed; worktree retained for review.")
                with self._lock:
                    runtime.active_execution = None
                self._transition(runtime, RunState.POLICY)
                return
            runtime.record.failed_operations.append("Patch export failed for a plan with no changed files.")
        execution = self._update_execution(runtime, execution, status=PlanStatus.SUCCEEDED, attempt=attempt)
        self._set_plan_status(runtime, plan, PlanStatus.SUCCEEDED)
        self._cleanup(runtime, execution)
        self._transition(runtime, RunState.POLICY)

    def _rollback(self, runtime: _Runtime, plan: RepairPlan, execution: PlanExecutionRecord, trigger: str) -> RollbackRecord:
        self._audit(runtime, AuditEventType.ROLLBACK_STARTED, {"plan_id": plan.id, "reason_code": trigger[:64]})
        rollback = self._repairer.rollback(plan, execution, trigger)
        if not isinstance(rollback, RollbackRecord):
            raise TypeError("Repairer returned an invalid rollback record.")
        self._append(runtime, "rollbacks", rollback)
        event_type = AuditEventType.ROLLBACK_COMPLETED if rollback.success else AuditEventType.ROLLBACK_FAILED
        self._audit(
            runtime,
            event_type,
            {"plan_id": plan.id, "reason_code": trigger, "success": rollback.success},
        )
        if not rollback.success:
            self._set_plan_status(runtime, plan, PlanStatus.REQUIRES_ATTENTION)
        return rollback

    def _cleanup(self, runtime: _Runtime, execution: PlanExecutionRecord) -> None:
        self._repairer.cleanup(execution)
        self._audit(runtime, AuditEventType.WORKTREE_REMOVED, {"plan_id": execution.plan_id})
        with self._lock:
            runtime.active_execution = None

    def _stop_run(self, runtime: _Runtime) -> None:
        try:
            if runtime.active_execution is not None and runtime.active_plan is not None:
                state = runtime.record.status.state
                if state is not RunState.ROLLING_BACK:
                    self._transition(runtime, RunState.ROLLING_BACK, finalizing=True)
                rollback = self._rollback(runtime, runtime.active_plan, runtime.active_execution, "RUN_STOPPED")
                if not rollback.success:
                    self._update_execution(runtime, runtime.active_execution, status=PlanStatus.REQUIRES_ATTENTION)
                    self._cleanup(runtime, runtime.active_execution)
                    self._fail(runtime, "ROLLBACK_FAILED", "The active worktree could not be safely rolled back.", rollback=False)
                    return
                self._set_plan_status(runtime, runtime.active_plan, PlanStatus.FAILED_ROLLED_BACK)
                self._update_execution(runtime, runtime.active_execution, status=PlanStatus.FAILED_ROLLED_BACK)
                self._cleanup(runtime, runtime.active_execution)
            self._finish(runtime, RunState.STOPPED)
        except Exception:  # noqa: BLE001 - a stop must still finish in a terminal state
            self._fail(runtime, "ROLLBACK_FAILED", "The active worktree could not be safely rolled back.", rollback=False)

    def _fail(self, runtime: _Runtime, code: str, message: str, *, rollback: bool) -> None:
        execution = runtime.active_execution
        plan = runtime.active_plan
        if rollback and execution is not None and plan is not None:
            if runtime.record.status.state is not RunState.ROLLING_BACK:
                try:
                    self._transition(runtime, RunState.ROLLING_BACK, finalizing=True)
                except Exception:  # noqa: BLE001 - failure finalization must continue
                    code = "ROLLBACK_FAILED"
                    message = "The active worktree could not be safely rolled back."
            try:
                rollback_result = self._rollback(runtime, plan, execution, code)
                if not rollback_result.success:
                    code = "ROLLBACK_FAILED"
                    message = "The active worktree could not be safely rolled back."
                    self._update_execution(runtime, execution, status=PlanStatus.REQUIRES_ATTENTION)
                else:
                    self._set_plan_status(runtime, plan, PlanStatus.FAILED_ROLLED_BACK)
                    self._update_execution(runtime, execution, status=PlanStatus.FAILED_ROLLED_BACK)
            except Exception:  # noqa: BLE001 - rollback failure supersedes the original failure
                code = "ROLLBACK_FAILED"
                message = "The active worktree could not be safely rolled back."
                self._set_plan_status(runtime, plan, PlanStatus.REQUIRES_ATTENTION)
            try:
                self._cleanup(runtime, execution)
            except Exception:  # noqa: BLE001 - retain terminal status even if cleanup fails
                code = "CLEANUP_FAILED"
                message = "The active worktree could not be safely cleaned up."
                with self._lock:
                    runtime.active_execution = None
                    runtime.record.failed_operations.append(message)
        with self._lock:
            if runtime.record.status.state not in TERMINAL_STATES:
                runtime.record.status = runtime.record.status.model_copy(
                    update={
                        "error": ModuleError(code=code, message=message, recoverable=False),
                        "updated_at": datetime.now(UTC),
                    }
                )
                try:
                    self._transition(
                        runtime,
                        RunState.FAILED,
                        finalizing=True,
                        force_terminal_failure=True,
                    )
                except Exception:  # noqa: BLE001 - terminalize if transition audit storage fails
                    runtime.record.status = runtime.record.status.model_copy(
                        update={"state": RunState.FAILED, "updated_at": datetime.now(UTC)}
                    )
                runtime.record.failed_operations.append(message)
                try:
                    self._audit(runtime, AuditEventType.RUN_FAILED, {"reason_code": code})
                except Exception:  # noqa: BLE001 - persist failure state even if audit storage failed
                    runtime.record.failed_operations.append("Failure audit event could not be persisted.")
            self._mark_finished(runtime)

    def _finish(self, runtime: _Runtime, state: RunState) -> None:
        if state not in TERMINAL_STATES:
            raise ValueError("A run can finish only in a terminal state.")
        self._transition(runtime, state)
        if state is RunState.COMPLETED:
            self._audit(runtime, AuditEventType.RUN_COMPLETED, {})
        elif state is RunState.STOPPED:
            self._audit(runtime, AuditEventType.RUN_STOPPED, {})
        self._mark_finished(runtime)

    def _mark_finished(self, runtime: _Runtime) -> None:
        with self._condition:
            runtime.record.finished_at = datetime.now(UTC)
            runtime.record.status = runtime.record.status.model_copy(
                update={"updated_at": runtime.record.finished_at}
            )
            self._release_repository(runtime)
            runtime.finished_event.set()
            self._condition.notify_all()
            if runtime.timeout_timer is not None:
                runtime.timeout_timer.cancel()

    def _release_repository(self, runtime: _Runtime) -> None:
        repo_key = os.path.normcase(os.path.realpath(runtime.record.repo_path))
        if self._active_repos.get(repo_key) == runtime.record.run_id:
            self._active_repos.pop(repo_key, None)
