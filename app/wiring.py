"""Construct the real, rule-based JARVIS pipeline."""

from __future__ import annotations

import os
from pathlib import Path

from app.analysis import RuffBanditAnalyzer
from app.audit.store import AuditStore
from app.discovery import RepositoryDiscovery
from app.orchestrator.engine import Engine
from app.planning.planner import build_repair_plans
from app.repair.service import GitRepairer
from app.verification.finding_verifier import FindingVerifier


class RulePlanner:
    """Adapt the shared planner result to the engine's Planner port."""

    def plan(self, confirmed):
        return build_repair_plans(confirmed).plans


def build_engine(
    workspace: str | None = None,
    *,
    approval_timeout_s: float = 600.0,
) -> Engine:
    """Create the engine and its durable audit store in the selected workspace."""
    project_root = Path(__file__).resolve().parents[1]
    selected = workspace or os.environ.get("JARVIS_WORKSPACE")
    workspace_path = Path(selected).expanduser() if selected else project_root / "jarvis_workspace"
    workspace_path = workspace_path.resolve(strict=False)
    workspace_path.mkdir(parents=True, exist_ok=True)

    return Engine(
        discovery=RepositoryDiscovery(),
        analyzer=RuffBanditAnalyzer(),
        verifier=FindingVerifier(),
        planner=RulePlanner(),
        repairer=GitRepairer(str(workspace_path)),
        audit_store=AuditStore(workspace_path / "audit.db"),
        approval_timeout_s=approval_timeout_s,
    )


__all__ = ["RulePlanner", "build_engine"]
