"""Fail-closed policy decisions for planned and actual repair changes."""

from __future__ import annotations

import fnmatch
import ntpath
import os
from collections.abc import Sequence

from app.safety.injection import MAX_SCAN_CHARS, blocking_hits, scan_text
from app.safety.protected import is_protected, normalize
from app.schemas import (
    MAX_MESSAGE_CHARS,
    PolicyDecision,
    PolicyStage,
    PolicyVerdict,
    RepairPlan,
    is_safe_rel_path,
)

ALLOW = PolicyVerdict.ALLOW
BLOCK = PolicyVerdict.BLOCK
NEED_APPROVAL = PolicyVerdict.NEED_APPROVAL
MAX_FILE_SIZE_TO_SCAN = 1_048_576
_CONFIG_PATTERNS = (
    "requirements*.txt", "setup.py", "setup.cfg", "pyproject.toml", "dockerfile*",
    "docker-compose*", ".github/**", "*.yml", "*.yaml", "makefile", "tox.ini", "*.toml",
)


def _plan_id(plan: object) -> str:
    candidate = getattr(plan, "id", None)
    return candidate if isinstance(candidate, str) and candidate else "invalid-plan"


def _decision(
    plan_id: str,
    verdict: PolicyVerdict,
    rule_hit: str,
    reason: str,
    stage: PolicyStage,
) -> PolicyDecision:
    return PolicyDecision(
        plan_id=plan_id,
        verdict=verdict,
        rule_hit=rule_hit,
        reason=(reason.strip() or "Policy decision unavailable.")[:MAX_MESSAGE_CHARS],
        stage=stage,
    )


def _block(plan_id: str, rule_hit: str, reason: str, stage: PolicyStage) -> PolicyDecision:
    return _decision(plan_id, BLOCK, rule_hit, reason, stage)


def _root_path(repo_path: object) -> str | None:
    if not isinstance(repo_path, str) or not repo_path or "\x00" in repo_path:
        return None
    try:
        if not os.path.isdir(repo_path):
            return None
        return os.path.realpath(repo_path)
    except (OSError, ValueError):
        return None


def _valid_relative_path(path: str) -> bool:
    portable = path.replace("\\", "/")
    drive, _ = ntpath.splitdrive(path)
    if drive or portable.startswith("/"):
        return False
    return is_safe_rel_path(path)


def _resolve_files(files: Sequence[object], root: str) -> tuple[list[tuple[str, str]], str | None]:
    """Validate all lexical and resolved paths before any file is opened."""
    resolved: list[tuple[str, str]] = []
    for item in files:
        if not isinstance(item, str) or not item or not _valid_relative_path(item):
            return [], "A target path is invalid."
        portable = item.replace("\\", "/")
        if any(part == ".." for part in portable.split("/")):
            return [], "A target path is invalid."
        candidate = os.path.join(root, *portable.split("/"))
        try:
            real_candidate = os.path.realpath(candidate)
            root_norm = os.path.normcase(root)
            candidate_norm = os.path.normcase(real_candidate)
            if os.path.commonpath((root_norm, candidate_norm)) != root_norm:
                return [], "A target path resolves outside the repository."
            resolved.append((item, real_candidate))
        except (OSError, ValueError):
            return [], "A target path cannot be safely resolved."
    return resolved, None


def _protected_paths(paths: list[tuple[str, str]], root: str) -> bool:
    for relative, resolved in paths:
        resolved_relative = os.path.relpath(resolved, root).replace(os.sep, "/")
        if is_protected(relative) or is_protected(resolved_relative):
            return True
    return False


def _config_path(path: str) -> bool:
    normalized = normalize(path)
    basename = normalized.rsplit("/", 1)[-1]
    for pattern in _CONFIG_PATTERNS:
        if "/" in pattern:
            if fnmatch.fnmatchcase(normalized, pattern):
                return True
        elif fnmatch.fnmatchcase(basename, pattern):
            return True
    return False


def _threshold_decision(
    plan_id: str,
    paths: Sequence[str],
    stage: PolicyStage,
) -> PolicyDecision:
    unique = {normalize(path) for path in paths}
    if len(unique) >= 3:
        return _decision(
            plan_id, NEED_APPROVAL, "R4-count",
            "Changes to three or more unique files need approval.", stage,
        )
    if any(_config_path(path) for path in unique):
        return _decision(
            plan_id, NEED_APPROVAL, "R4-config",
            "A build or configuration file needs approval.", stage,
        )
    return _decision(plan_id, ALLOW, "R5-allow", "Changes meet the bounded policy.", stage)


def _injection_decision(
    plan: RepairPlan,
    paths: list[tuple[str, str]],
    root: str,
) -> PolicyDecision | None:
    for hit in blocking_hits(scan_text(plan.description)):
        return _block(
            plan.id, "R1-injection",
            f"Injection pattern {hit.pattern_id} found in plan description.", PolicyStage.PLAN,
        )
    for relative, resolved in paths:
        # Recheck the resolved name immediately before reading to avoid following a
        # symlink that changed after the first containment/protection checks.
        if not _inside_root(root, resolved):
            return _block(plan.id, "R2-path", "A target path resolves outside the repository.", PolicyStage.PLAN)
        resolved_relative = os.path.relpath(resolved, root).replace(os.sep, "/")
        if is_protected(relative) or is_protected(resolved_relative):
            return _block(plan.id, "R2-protected", "A protected file is included in the plan.", PolicyStage.PLAN)
        try:
            if not os.path.isfile(resolved):
                continue
            if os.path.getsize(resolved) > MAX_FILE_SIZE_TO_SCAN:
                return _block(plan.id, "R0-invalid", "A target file exceeds the safe inspection limit.", PolicyStage.PLAN)
            with open(resolved, "r", encoding="utf-8", errors="replace") as source:
                text = source.read(MAX_SCAN_CHARS)
        except OSError:
            return _block(plan.id, "R0-invalid", "A target file could not be safely inspected.", PolicyStage.PLAN)
        hits = blocking_hits(scan_text(text))
        if hits:
            hit = hits[0]
            return _block(
                plan.id, "R1-injection",
                f"Injection pattern {hit.pattern_id} found in {relative}.", PolicyStage.PLAN,
            )
    return None


def _inside_root(root: str, path: str) -> bool:
    try:
        root_norm = os.path.normcase(os.path.realpath(root))
        path_norm = os.path.normcase(os.path.realpath(path))
        return os.path.commonpath((root_norm, path_norm)) == root_norm
    except (OSError, ValueError):
        return False


def _validate_plan(plan: object, repo_path: object, stage: PolicyStage) -> tuple[str, str, list[str]] | PolicyDecision:
    plan_id = _plan_id(plan)
    if not isinstance(plan, RepairPlan):
        return _block(plan_id, "R0-invalid", "A valid repair plan is required.", stage)
    files = getattr(plan, "files", None)
    if not isinstance(files, list) or not files:
        return _block(plan_id, "R0-invalid", "The plan must include target files.", stage)
    root = _root_path(repo_path)
    if root is None:
        return _block(plan_id, "R0-invalid", "The repository path is not an existing directory.", stage)
    if any(not isinstance(item, str) for item in files):
        return _block(plan_id, "R0-invalid", "Every target file must be a path string.", stage)
    return plan_id, root, files


def evaluate_plan(plan: RepairPlan, repo_path: str) -> PolicyDecision:
    """Evaluate a plan, validating all paths before scanning repository text."""
    stage = PolicyStage.PLAN
    plan_id = _plan_id(plan)
    try:
        validated = _validate_plan(plan, repo_path, stage)
        if isinstance(validated, PolicyDecision):
            return validated
        plan_id, root, files = validated
        resolved, error = _resolve_files(files, root)
        if error:
            return _block(plan_id, "R2-path", error, stage)
        if _protected_paths(resolved, root):
            return _block(plan_id, "R2-protected", "A protected file is included in the plan.", stage)
        injection = _injection_decision(plan, resolved, root)
        if injection is not None:
            return injection
        return _threshold_decision(plan_id, files, stage)
    except Exception:  # noqa: BLE001 - policy must fail closed on unexpected errors
        return _block(plan_id, "R0-invalid", "Policy evaluation could not safely complete.", stage)


def evaluate_changes(
    plan: RepairPlan,
    changed_files: Sequence[str],
    repo_path: str,
) -> PolicyDecision:
    """Recheck actual patch paths without reading repository file contents."""
    stage = PolicyStage.PATCH
    plan_id = _plan_id(plan)
    try:
        validated = _validate_plan(plan, repo_path, stage)
        if isinstance(validated, PolicyDecision):
            return validated
        plan_id, root, plan_files = validated
        if not isinstance(changed_files, Sequence) or isinstance(changed_files, (str, bytes)) or not changed_files:
            return _block(plan_id, "R0-invalid", "The patch must report changed files.", stage)
        if any(not isinstance(item, str) for item in changed_files):
            return _block(plan_id, "R0-invalid", "Every changed file must be a path string.", stage)
        plan_paths, error = _resolve_files(plan_files, root)
        if error:
            return _block(plan_id, "R2-path", error, stage)
        changed_paths, error = _resolve_files(changed_files, root)
        if error:
            return _block(plan_id, "R2-path", error, stage)
        if _protected_paths(plan_paths + changed_paths, root):
            return _block(plan_id, "R2-protected", "A protected file is included in the patch.", stage)
        planned = {normalize(path) for path in plan_files}
        if any(normalize(path) not in planned for path in changed_files):
            return _block(plan_id, "R6-unplanned-change", "The patch changes a file outside the approved plan.", stage)
        return _threshold_decision(plan_id, changed_files, stage)
    except Exception:  # noqa: BLE001 - policy must fail closed on unexpected errors
        return _block(plan_id, "R0-invalid", "Policy evaluation could not safely complete.", stage)
