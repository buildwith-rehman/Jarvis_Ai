"""Small dependency fakes for engine state-machine tests."""

from __future__ import annotations

import threading
from datetime import UTC, datetime

from app.schemas import (
    AnalysisResult,
    CheckStatus,
    Confidence,
    Finding,
    FindingSource,
    FindingStatus,
    FixApplicability,
    PatchArtifact,
    PlanExecutionRecord,
    PlanStatus,
    RepairPlan,
    RepairStrategy,
    RepositoryContext,
    RollbackRecord,
    RunBudget,
    RunRequest,
    Severity,
    VerificationResult,
)


def make_request(repo_path: str, *, max_retries: int = 0, max_run_seconds: int = 60) -> RunRequest:
    return RunRequest(
        repo_path=repo_path,
        allow_llm=False,
        max_retries=max_retries,
        budget=RunBudget(max_run_seconds=max_run_seconds),
    )


def make_context(repo_path: str) -> RepositoryContext:
    return RepositoryContext(
        root=repo_path,
        files=["src/main.py"],
        test_files=[],
        manifests=[],
        import_graph={},
        skipped=[],
        warnings=[],
    )


def make_finding(status: FindingStatus = FindingStatus.CONFIRMED) -> Finding:
    return Finding(
        id="finding-1",
        tool="ruff",
        rule_id="F401",
        file="src/main.py",
        line=1,
        severity=Severity.LOW,
        message="unused import",
        evidence="import unused",
        status=status,
        source=FindingSource.TOOL,
        confidence=Confidence.HIGH,
        fix_applicability=FixApplicability.SAFE,
    )


def make_plan(plan_id: str = "plan-1") -> RepairPlan:
    return RepairPlan(
        id=plan_id,
        finding_ids=["finding-1"],
        files=["src/main.py"],
        strategy=RepairStrategy.RULE_BASED,
        description="remove the unused import",
        risk=Severity.LOW,
        recipe_id="remove-unused-import",
    )


class FakeDiscovery:
    def __init__(self, repo_path: str, *, entered: threading.Event | None = None, release: threading.Event | None = None):
        self.repo_path = repo_path
        self.entered = entered
        self.release = release
        self.error: Exception | None = None

    def build_context(self, repo_path: str) -> RepositoryContext:
        if self.entered is not None:
            self.entered.set()
        if self.release is not None:
            self.release.wait(2.0)
        if self.error is not None:
            raise self.error
        return make_context(repo_path)


class FakeAnalyzer:
    def __init__(self, findings: list[Finding] | None = None):
        self.findings = [make_finding()] if findings is None else findings
        self.error: Exception | None = None

    def analyze(self, ctx: RepositoryContext, repo_path: str) -> AnalysisResult:
        if self.error is not None:
            raise self.error
        return AnalysisResult(findings=self.findings, tool_runs=[])


class FakeVerifier:
    def verify(self, findings: list[Finding], repo_path: str) -> list[Finding]:
        return findings


class FakePlanner:
    def __init__(self, plans: list[RepairPlan] | None = None):
        self.plans = [make_plan()] if plans is None else plans

    def plan(self, confirmed: list[Finding]) -> list[RepairPlan]:
        return self.plans if confirmed else []


class FakeRepairer:
    def __init__(
        self,
        *,
        dirty: bool = False,
        test_results: list[bool] | None = None,
        rollback_success: bool = True,
        test_started: threading.Event | None = None,
        test_wait_for_stop: bool = False,
    ):
        self.dirty = dirty
        self.test_results = [True] if test_results is None else list(test_results)
        self.rollback_success = rollback_success
        self.test_started = test_started
        self.test_wait_for_stop = test_wait_for_stop
        self.prepare_calls = 0
        self.apply_calls = 0
        self.test_calls = 0
        self.rollback_calls = 0
        self.cleanup_calls = 0
        self.applied_files: list[str] = []
        self.stop_seen = False
        self.apply_error: Exception | None = None
        self.export_error: Exception | None = None
        self.export_none = False

    def is_dirty(self, repo_path: str) -> bool:
        return self.dirty

    def prepare(self, plan: RepairPlan, repo_path: str) -> PlanExecutionRecord:
        self.prepare_calls += 1
        return PlanExecutionRecord(
            plan_id=plan.id,
            worktree_path=f"{repo_path}/.worktrees/{plan.id}",
            base_commit="abcdef0",
            branch=f"work/{plan.id}",
            status=PlanStatus.PENDING,
        )

    def apply(self, plan: RepairPlan, execution: PlanExecutionRecord, attempt: int) -> list[str]:
        self.apply_calls += 1
        if self.apply_error is not None:
            raise self.apply_error
        self.applied_files.extend(plan.files)
        return list(plan.files)

    def test(
        self,
        plan: RepairPlan,
        execution: PlanExecutionRecord,
        attempt: int,
        stop_event: threading.Event,
    ) -> VerificationResult:
        self.test_calls += 1
        if self.test_started is not None:
            self.test_started.set()
        if self.test_wait_for_stop:
            self.stop_seen = stop_event.wait(2.0)
        passed = self.test_results[min(self.test_calls - 1, len(self.test_results) - 1)]
        return VerificationResult(
            plan_id=plan.id,
            attempt=attempt,
            command=["pytest", "-q"],
            exit_code=0 if passed else 1,
            passed=passed,
            status=CheckStatus.PASSED if passed else CheckStatus.FAILED,
            timed_out=False,
            duration_seconds=0.01,
            output_excerpt="passed" if passed else "failed",
        )

    def rollback(self, plan: RepairPlan, execution: PlanExecutionRecord, trigger: str) -> RollbackRecord:
        self.rollback_calls += 1
        return RollbackRecord(
            plan_id=plan.id,
            trigger=trigger,
            changed_files=list(plan.files),
            proof="worktree diff empty" if self.rollback_success else "rollback incomplete",
            success=self.rollback_success,
            finished_at=datetime.now(UTC),
            diff_empty=self.rollback_success,
            user_tree_unchanged=self.rollback_success,
        )

    def cleanup(self, execution: PlanExecutionRecord) -> None:
        self.cleanup_calls += 1

    def export_patch(self, plan: RepairPlan, execution: PlanExecutionRecord) -> PatchArtifact | None:
        if self.export_error is not None:
            raise self.export_error
        if self.export_none:
            return None
        return PatchArtifact(plan_id=plan.id, diff_path="patches/plan.diff", diff_sha256="0" * 64,
                             files_changed=list(plan.files), lines_added=0, lines_removed=1)


class FakeClock:
    def __init__(self, value: float = 0.0):
        self.value = value

    def __call__(self) -> float:
        return self.value
