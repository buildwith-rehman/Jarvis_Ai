"""Protocols for the orchestrator's independently replaceable modules."""

from __future__ import annotations

from threading import Event
from typing import Protocol

from app.schemas import (
    AnalysisResult,
    Finding,
    PatchArtifact,
    PlanExecutionRecord,
    RepairPlan,
    RepositoryContext,
    RollbackRecord,
    VerificationResult,
)


class Discovery(Protocol):
    def build_context(self, repo_path: str) -> RepositoryContext: ...


class Analyzer(Protocol):
    def analyze(self, ctx: RepositoryContext, repo_path: str) -> AnalysisResult: ...


class Verifier(Protocol):
    def verify(self, findings: list[Finding], repo_path: str) -> list[Finding]: ...


class Planner(Protocol):
    def plan(self, confirmed: list[Finding]) -> list[RepairPlan]: ...


class Repairer(Protocol):
    def is_dirty(self, repo_path: str) -> bool: ...

    def prepare(self, plan: RepairPlan, repo_path: str) -> PlanExecutionRecord: ...

    def apply(self, plan: RepairPlan, execution: PlanExecutionRecord, attempt: int) -> list[str]: ...

    def test(
        self,
        plan: RepairPlan,
        execution: PlanExecutionRecord,
        attempt: int,
        stop_event: Event,
    ) -> VerificationResult: ...

    def rollback(self, plan: RepairPlan, execution: PlanExecutionRecord, trigger: str) -> RollbackRecord: ...

    def export_patch(self, plan: RepairPlan, execution: PlanExecutionRecord) -> PatchArtifact | None: ...

    def cleanup(self, execution: PlanExecutionRecord) -> None: ...
