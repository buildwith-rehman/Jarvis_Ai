"""Turn verified findings into a conservative, reviewable repair plan.

The planner does not invent patches. It ranks findings and records the evidence
and bounded action supplied by analysis; a human or repair agent must provide
an explicit diff before any source file is changed.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from app.schemas import (
    MAX_MESSAGE_CHARS,
    Finding,
    FindingSource,
    FindingStatus,
    RepairStrategy,
    Severity,
)
from app.schemas import RepairPlan as SharedRepairPlan

_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _value(item: Any, *names: str, default: Any = None) -> Any:
    """Read a field from a dict or a model object without coupling to schemas."""
    for name in names:
        if isinstance(item, dict) and name in item:
            value = item[name]
            if value is not None:
                return getattr(value, "value", value)
        if hasattr(item, name):
            value = getattr(item, name)
            if value is not None:
                return getattr(value, "value", value)
    return default


@dataclass(frozen=True)
class RepairStep:
    finding_id: str
    title: str
    severity: str
    file_path: str | None
    start_line: int | None
    end_line: int | None
    action: str
    evidence: str
    confidence: float | None = None
    blocked_reason: str | None = None

    @property
    def actionable(self) -> bool:
        return self.blocked_reason is None and self.file_path is not None and bool(self.action.strip())


@dataclass(frozen=True)
class RepairPlan:
    steps: tuple[RepairStep, ...]
    skipped: tuple[tuple[str, str], ...] = field(default_factory=tuple)
    requires_approval: bool = True
    notes: tuple[str, ...] = ("Review the diff before accepting any repair.",)

    @property
    def actionable_steps(self) -> tuple[RepairStep, ...]:
        return tuple(step for step in self.steps if step.actionable)


def build_plan(findings: Iterable[Any], policy_decision: Any = None) -> RepairPlan:
    """Build a stable plan from verified findings.

    Findings should carry IDs, evidence, file/line locations, and a concrete
    recommendation. Missing evidence or locations are surfaced as skipped
    items; the planner never guesses a repair. A blocking policy decision
    produces an empty plan. All plans require human approval before application.
    """
    if policy_decision is None:
        decision = "ALLOW"
    else:
        raw_decision = _value(policy_decision, "verdict", "decision", "action", "status")
        decision = raw_decision.upper() if isinstance(raw_decision, str) else None
        if decision not in {"ALLOW", "NEED_APPROVAL"}:
            reason = "Policy blocked repairs" if decision == "BLOCK" else "Policy verdict missing or unrecognized"
            return RepairPlan(steps=(), skipped=(("*", f"{reason}: {decision or 'unknown'}"),))

    prepared: list[tuple[int, int, RepairStep]] = []
    skipped: list[tuple[str, str]] = []
    for index, finding in enumerate(findings):
        finding_id = str(_value(finding, "id", "finding_id", default=f"finding-{index + 1}"))
        evidence = str(_value(finding, "evidence", "proof", default="") or "").strip()
        file_path = _value(finding, "file_path", "path", "file")
        if file_path is not None:
            file_path = str(file_path)
        action = str(_value(finding, "recommended_action", "recommendation", "suggested_fix", "fix", default="") or "").strip()
        blocked_reason = None
        if not evidence:
            blocked_reason = "Finding has no evidence; verify it before planning a repair."
        elif not file_path:
            blocked_reason = "Finding has no file location; no bounded repair can be planned."
        elif not action:
            blocked_reason = "Finding has no explicit repair recommendation; planner will not invent one."

        severity_value = _value(finding, "severity", "level", default="info")
        severity = str(severity_value).lower()
        try:
            start = int(_value(finding, "start_line", "line", "line_number"))
            if start < 1:
                start = None
        except (TypeError, ValueError):
            start = None
        try:
            end = int(_value(finding, "end_line", default=start))
            if end is not None and (start is None or end < start):
                end = None
        except (TypeError, ValueError):
            end = start
        confidence = _value(finding, "confidence")
        try:
            confidence = float(confidence) if confidence is not None else None
        except (TypeError, ValueError):
            confidence = None
        if confidence is not None and not 0 <= confidence <= 1:
            confidence = None

        step = RepairStep(
            finding_id=finding_id,
            title=str(_value(finding, "title", "message", "name", default=finding_id)),
            severity=severity,
            file_path=file_path,
            start_line=start,
            end_line=end,
            action=action,
            evidence=evidence,
            confidence=confidence,
            blocked_reason=blocked_reason,
        )
        if blocked_reason:
            skipped.append((finding_id, blocked_reason))
        prepared.append((_SEVERITY_ORDER.get(severity, 4), index, step))

    prepared.sort(key=lambda row: (row[0], row[1]))
    return RepairPlan(steps=tuple(row[2] for row in prepared), skipped=tuple(skipped))


@dataclass(frozen=True)
class PlanningResult:
    plans: list[SharedRepairPlan]
    skipped: list[tuple[str, str]]


def build_repair_plans(findings: Iterable[Finding], *, directory_depth: int | None = None) -> PlanningResult:
    """Group confirmed tool findings into deterministic Ruff repair plans."""
    skipped: list[tuple[str, str]] = []
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    seen_ids: set[str] = set()
    for finding in findings:
        if finding.id in seen_ids:
            skipped.append((finding.id, "duplicate finding id"))
            continue
        seen_ids.add(finding.id)
        if finding.status is not FindingStatus.CONFIRMED:
            skipped.append((finding.id, "finding is not confirmed"))
            continue
        if finding.source is not FindingSource.TOOL:
            skipped.append((finding.id, "finding source is not TOOL"))
            continue
        if finding.fix_applicability.value != "SAFE":
            skipped.append((finding.id, "fix is not SAFE"))
            continue
        recipe = f"ruff-fix-{finding.rule_id}" if finding.tool.casefold() == "ruff" else None
        if recipe is None:
            skipped.append((finding.id, "no repair recipe"))
            continue
        parts = finding.file.split("/")[:-1]
        if directory_depth is not None:
            parts = parts[:max(0, directory_depth)]
        groups.setdefault((finding.tool, finding.rule_id, "/".join(parts)), []).append(finding)
    ranked: list[tuple[int, str, SharedRepairPlan]] = []
    severity_rank = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}
    for (tool, rule_id, _directory), items in groups.items():
        ids = sorted(item.id for item in items)
        files = sorted({item.file for item in items})
        digest = hashlib.sha256(("|".join(ids) + "|" + "|".join(files)).encode()).hexdigest()[:12]
        plan_id = f"plan-{digest}"
        description = "; ".join(item.message for item in sorted(items, key=lambda f: f.id))[:MAX_MESSAGE_CHARS]
        risk = min((item.severity for item in items), key=lambda s: severity_rank[s])
        rank = severity_rank[risk]
        ranked.append((rank, plan_id, SharedRepairPlan(
            id=plan_id, finding_ids=ids, files=files, strategy=RepairStrategy.RULE_BASED,
            description=description, risk=risk, recipe_id=f"ruff-fix-{rule_id}",
        )))
    ranked.sort(key=lambda row: (row[0], row[1]))
    return PlanningResult([row[2].model_copy(update={"priority": index}) for index, row in enumerate(ranked)], skipped)
