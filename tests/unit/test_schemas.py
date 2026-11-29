"""Schema contract and state-transition tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from pydantic import TypeAdapter, ValidationError

from app.schemas import (
    ALLOWED_TRANSITIONS,
    TERMINAL_STATES,
    AnalysisResult,
    ApprovalDecision,
    ApprovalRecord,
    ApprovalRequest,
    AuditEvent,
    AuditEventType,
    CheckStatus,
    Confidence,
    Finding,
    FindingStatus,
    FixApplicability,
    InjectionAlert,
    KillResult,
    LLMCallRecord,
    ModuleError,
    Observation,
    PatchArtifact,
    PatchEdit,
    PatchProposal,
    PlanExecutionRecord,
    PolicyDecision,
    PolicyStage,
    PolicyVerdict,
    RepairPlan,
    RepairStrategy,
    RepositoryContext,
    RepoStateSnapshot,
    RollbackRecord,
    RunBudget,
    RunCreated,
    RunReport,
    RunRequest,
    RunState,
    RunStatus,
    SafeId,
    Severity,
    ToolRun,
    VerificationResult,
    can_transition,
    is_safe_rel_path,
)

NOW = datetime.now(UTC)
SHA = "a" * 64


def sample_finding(status: FindingStatus = FindingStatus.CONFIRMED) -> Finding:
    return Finding(
        id="finding-1",
        tool="ruff",
        rule_id="F401",
        file="src/main.py",
        line=2,
        severity=Severity.LOW,
        message="Unused import",
        evidence="F401 at line 2" if status is FindingStatus.CONFIRMED else "",
        status=status,
    )


def sample_report() -> RunReport:
    return RunReport(
        run_id="run-1",
        repo_path="C:/repo",
        started_at=NOW,
        finished_at=NOW,
        final_state=RunState.COMPLETED,
        repository=None,
        confirmed_findings=[sample_finding()],
        potential_findings=[],
        unverified_observations=[],
        policy_decisions=[],
        approvals=[],
        plans=[],
        executions=[],
        test_results=[],
        rollbacks=[],
        failed_operations=[],
        not_attempted=[],
        security_observations=[],
        limitations=["No automated repair was requested."],
        llm_calls=[],
    )


def full_repair_report() -> RunReport:
    plans = [
        RepairPlan(
            id="plan-success", finding_ids=["finding-1"], files=["src/main.py"],
            strategy=RepairStrategy.RULE_BASED, description="safe repair", risk=Severity.LOW,
            recipe_id="remove-import",
        ),
        RepairPlan(
            id="plan-rollback", finding_ids=["finding-1"], files=["src/main.py"],
            strategy=RepairStrategy.RULE_BASED, description="repair rolled back", risk=Severity.LOW,
            recipe_id="remove-import",
        ),
    ]
    return RunReport(
        run_id="run-1", repo_path="C:/repo", started_at=NOW, finished_at=NOW,
        final_state=RunState.COMPLETED, repository=None,
        confirmed_findings=[sample_finding()], potential_findings=[], unverified_observations=[],
        policy_decisions=[
            PolicyDecision(plan_id="plan-success", verdict="ALLOW", rule_hit="SAFE", reason="allowed"),
            PolicyDecision(plan_id="plan-rollback", verdict="ALLOW", rule_hit="SAFE", reason="allowed"),
        ], approvals=[], plans=plans,
        executions=[
            PlanExecutionRecord(plan_id="plan-success", worktree_path="C:/tmp/one", base_commit="a" * 40,
                                branch="archiguard/one", status="SUCCEEDED"),
            PlanExecutionRecord(plan_id="plan-rollback", worktree_path="C:/tmp/two", base_commit="b" * 40,
                                branch="archiguard/two", status="FAILED_ROLLED_BACK"),
        ],
        test_results=[VerificationResult(plan_id="plan-success", attempt=1, command=["pytest"],
                                         exit_code=0, passed=True, status=CheckStatus.PASSED, duration_seconds=0,
                                         output_excerpt="passed")],
        rollbacks=[RollbackRecord(plan_id="plan-rollback", trigger="test_failure", changed_files=["src/main.py"],
                                  proof="worktree diff empty", success=True, finished_at=NOW,
                                  diff_empty=True, user_tree_unchanged=True)],
        failed_operations=[], not_attempted=[], security_observations=[],
        limitations=["No limitations"], llm_calls=[],
    )


def all_model_samples() -> list[object]:
    edit = PatchEdit(
        file="src/main.py",
        start_line=1,
        end_line=1,
        expected_original_sha256=SHA,
        new_text="print('safe')",
    )
    plan = RepairPlan(
        id="plan-1",
        finding_ids=["finding-1"],
        files=["src/main.py"],
        strategy=RepairStrategy.RULE_BASED,
        description="Remove unused import",
        risk=Severity.LOW,
        recipe_id="remove-import",
    )
    return [
        ModuleError(code="E001", message="Example error", recoverable=True),
        RunRequest(repo_path="C:/repo"),
        RunStatus(run_id="run-1", state=RunState.IDLE, current_plan_id=None, updated_at=NOW,
                  error=None, llm_calls_remaining=None),
        RepositoryContext(
            root="C:/repo", files=["src/main.py"], test_files=[], manifests=[],
            import_graph={"src/main.py": ["os"]}, skipped=[], warnings=[],
        ),
        sample_finding(),
        plan,
        PolicyDecision(plan_id="plan-1", verdict=PolicyVerdict.ALLOW, rule_hit="RULE-A", reason="safe"),
        ApprovalRecord(plan_id="plan-1", decision=ApprovalDecision.APPROVED, decided_by="reviewer", decided_at=NOW),
        edit,
        PatchProposal(plan_id="plan-1", edits=[edit], source=RepairStrategy.RULE_BASED),
        VerificationResult(
            plan_id="plan-1", attempt=1, command=["pytest", "-q"], exit_code=0,
            passed=True, status=CheckStatus.PASSED, duration_seconds=0.1, output_excerpt="1 passed",
        ),
        RollbackRecord(
            plan_id="plan-1", trigger="test_failure", changed_files=["src/main.py"],
            proof="worktree diff empty", success=True, finished_at=NOW,
            diff_empty=True, user_tree_unchanged=True,
        ),
        PlanExecutionRecord(
            plan_id="plan-1", worktree_path="C:/tmp/wt", base_commit="a" * 40,
            branch="archiguard/run-1",
        ),
        RunBudget(),
        ToolRun(tool="ruff", version="0.17", command=["ruff", "check"], exit_code=0,
                duration_seconds=0.1, error=None),
        AnalysisResult(findings=[sample_finding()], tool_runs=[ToolRun(
            tool="ruff", version="0.17", command=["ruff", "check"], exit_code=0,
            duration_seconds=0.1, error=None,
        )]),
        RepoStateSnapshot(head_sha="a" * 40, status_sha256=SHA, captured_at=NOW),
        InjectionAlert(file="src/main.py", line=1, pattern_id="INJ-1", reason="flagged", action="FLAGGED"),
        PatchArtifact(plan_id="plan-1", diff_path="artifacts/patch.diff", diff_sha256=SHA,
                      files_changed=["src/main.py"], lines_added=1, lines_removed=1),
        RunCreated(run_id="run-1"),
        ApprovalRequest(plan_id="plan-1", decision=ApprovalDecision.APPROVED, decided_by="reviewer"),
        KillResult(run_id="run-1", state=RunState.STOPPED, confirmed=True),
        LLMCallRecord(
            run_id="run-1", request_id="request-1", purpose="triage", provider="local",
            model="small", prompt_sha256=SHA, prompt_size_bytes=32, attempt=1,
            duration_seconds=0.2, outcome="blocked",
        ),
        Observation(run_id="run-1", text="Possible issue", severity=Severity.INFO),
        AuditEvent(
            run_id="run-1", seq=0, type=AuditEventType.RUN_CREATED, timestamp=NOW,
            payload={"state": "IDLE"},
        ),
        sample_report(),
    ]


def test_defaults_and_retry_bounds() -> None:
    request = RunRequest(repo_path="repo")
    assert request.allow_llm is False
    assert request.max_retries == 2
    with pytest.raises(ValidationError):
        RunRequest(repo_path="repo", max_retries=6)
    with pytest.raises(ValidationError):
        RunRequest(repo_path="repo", allow_llm="yes")
    with pytest.raises(ValidationError):
        RunRequest(repo_path=" ")
    with pytest.raises(ValidationError):
        RunRequest(repo_path="repo\x00name")
    with pytest.raises(ValidationError):
        RunRequest(repo_path="repo", max_retries=True)


def test_new_public_schema_names_are_exported() -> None:
    from app import schemas

    expected = {
        "Confidence", "FixApplicability", "PolicyStage", "CheckStatus", "ToolRun",
        "AnalysisResult", "InjectionAlert", "PatchArtifact", "RepoStateSnapshot",
        "RunBudget", "RunCreated", "ApprovalRequest", "KillResult", "is_safe_rel_path",
    }
    assert expected <= set(schemas.__all__)
    assert all(hasattr(schemas, name) for name in expected)


def test_is_safe_rel_path_is_non_raising_and_matches_contract() -> None:
    for value in ("con.py", "a:b.txt", ".env "):
        assert is_safe_rel_path(value) is False
    for value in ("a b/c d.py", "src/main.py", ".env", "résumé.py"):
        assert is_safe_rel_path(value) is True
    assert is_safe_rel_path(123) is False  # type: ignore[arg-type]


def test_drive_prefix_and_embedded_colon_have_distinct_errors() -> None:
    for value in ("C:", "C:/x"):
        with pytest.raises(ValidationError, match="Windows drive path"):
            RepositoryContext(root="repo", files=[value], test_files=[], manifests=[], import_graph={}, skipped=[], warnings=[])
    with pytest.raises(ValidationError, match="path must not contain ':'"):
        RepositoryContext(root="repo", files=["a:b.txt"], test_files=[], manifests=[], import_graph={}, skipped=[], warnings=[])


def test_run_budget_bounds_and_run_request_path_limit() -> None:
    budget = RunBudget()
    assert (budget.max_plans, budget.max_run_seconds, budget.tool_timeout_seconds, budget.test_timeout_seconds) == (10, 900, 60, 120)
    for field, value in (("max_plans", 0), ("max_plans", 51), ("max_run_seconds", 59),
                         ("max_run_seconds", 3601), ("tool_timeout_seconds", 4),
                         ("tool_timeout_seconds", 301), ("test_timeout_seconds", 4),
                         ("test_timeout_seconds", 601)):
        with pytest.raises(ValidationError):
            RunBudget(**{field: value})
    assert len(RunRequest(repo_path="r").repo_path) == 1
    with pytest.raises(ValidationError):
        RunRequest(repo_path="r" * 4097)


def test_rule_based_plans_need_nonblank_recipe_and_priority_defaults() -> None:
    values = {"id": "plan-1", "finding_ids": ["finding-1"], "files": ["src/main.py"],
              "strategy": "RULE_BASED", "description": "repair", "risk": "LOW"}
    with pytest.raises(ValidationError, match="require a non-empty recipe_id"):
        RepairPlan(**values)
    with pytest.raises(ValidationError, match="recipe_id must not be empty"):
        RepairPlan(**{**values, "recipe_id": "   "})
    plan = RepairPlan(**{**values, "recipe_id": "recipe-1"})
    assert plan.priority == 0
    assert RepairPlan(**{**values, "strategy": "LLM_PATCH"}).recipe_id is None
    with pytest.raises(ValidationError):
        RepairPlan(**{**values, "recipe_id": "recipe-1", "priority": -1})


def test_finding_additional_location_and_assessment_fields() -> None:
    finding = sample_finding().model_copy(update={
        "end_line": 4, "column": 2, "confidence": Confidence.HIGH,
        "fix_applicability": FixApplicability.SAFE, "verification_note": "verified",
    })
    assert type(finding).model_validate_json(finding.model_dump_json()) == finding
    with pytest.raises(ValidationError, match="end_line"):
        Finding(id="finding-1", tool="ruff", rule_id="F401", file="src/main.py", line=3,
                end_line=2, severity="LOW", message="x", evidence="proof", status="CONFIRMED")
    with pytest.raises(ValidationError):
        Finding(id="finding-1", tool="ruff", rule_id="F401", file="src/main.py", line=1,
                severity="LOW", message="x", evidence="proof", status="CONFIRMED",
                verification_note="x" * 2001)


def test_policy_stage_default_and_patch_stage() -> None:
    decision = PolicyDecision(plan_id="p", verdict="ALLOW", rule_hit="R", reason="safe")
    assert decision.stage is PolicyStage.PLAN
    assert PolicyDecision(plan_id="p", verdict="ALLOW", rule_hit="R", reason="safe",
                          stage=PolicyStage.PATCH).stage is PolicyStage.PATCH


def test_rollback_success_requires_both_integrity_flags() -> None:
    values = {"plan_id": "p", "trigger": "failure", "changed_files": [], "proof": "proof",
              "success": True, "finished_at": NOW, "diff_empty": False, "user_tree_unchanged": True}
    with pytest.raises(ValidationError, match="requires diff_empty and user_tree_unchanged"):
        RollbackRecord(**values)


def test_kill_confirmation_requires_stopped_state() -> None:
    with pytest.raises(ValidationError, match="only when state is STOPPED"):
        KillResult(run_id="run-1", state=RunState.TESTING, confirmed=True)


def test_verification_status_contract() -> None:
    base = {"plan_id": "p", "attempt": 1, "command": ["pytest"], "duration_seconds": 0,
            "output_excerpt": ""}
    success = VerificationResult(**{**base, "exit_code": 0, "passed": True, "status": CheckStatus.PASSED})
    assert type(success).model_validate_json(success.model_dump_json()) == success
    invalid_cases = [
        {"exit_code": 1, "passed": True, "status": CheckStatus.PASSED},
        {"exit_code": 0, "passed": False, "status": CheckStatus.PASSED},
        {"exit_code": 0, "passed": False, "timed_out": False, "status": CheckStatus.TIMED_OUT},
        {"exit_code": 0, "passed": False, "status": CheckStatus.STOPPED},
        {"exit_code": None, "passed": True, "status": CheckStatus.FAILED},
        {"exit_code": 0, "passed": False, "timed_out": True, "status": CheckStatus.UNAVAILABLE},
    ]
    for fields in invalid_cases:
        with pytest.raises(ValidationError):
            VerificationResult(**{**base, **fields})
    for status in (CheckStatus.STOPPED, CheckStatus.UNAVAILABLE):
        valid = VerificationResult(**{**base, "exit_code": None, "passed": False, "status": status})
        assert type(valid).model_validate_json(valid.model_dump_json()) == valid


def test_repo_snapshot_requires_aware_datetime_and_hashes() -> None:
    snapshot = RepoStateSnapshot(head_sha="a" * 40, status_sha256=SHA, captured_at=NOW)
    assert type(snapshot).model_validate_json(snapshot.model_dump_json()) == snapshot
    with pytest.raises(ValidationError, match="timezone-aware"):
        RepoStateSnapshot(head_sha="a" * 40, status_sha256=SHA, captured_at=datetime(2025, 1, 1))
    with pytest.raises(ValidationError):
        RepoStateSnapshot(head_sha="not-a-commit", status_sha256=SHA, captured_at=NOW)


def test_injection_alert_and_patch_artifact_reject_content_or_invalid_data() -> None:
    alert = InjectionAlert(file="src/main.py", line=None, pattern_id="PROMPT-1", reason="scanner hit", action="BLOCKED")
    artifact = PatchArtifact(plan_id="p", diff_path="artifacts/change.diff", diff_sha256=SHA,
                             files_changed=["src/main.py"], lines_added=1, lines_removed=0)
    assert type(alert).model_validate_json(alert.model_dump_json()) == alert
    assert type(artifact).model_validate_json(artifact.model_dump_json()) == artifact
    with pytest.raises(ValidationError):
        InjectionAlert(file="x.py", line=1, pattern_id="P", reason="reason", action="FLAGGED", matched_text="secret")
    with pytest.raises(ValidationError):
        InjectionAlert(file="x.py", pattern_id="P", reason="reason", action="FLAGGED")
    with pytest.raises(ValidationError):
        InjectionAlert(file="x.py", line=0, pattern_id="P", reason="reason", action="FLAGGED")
    with pytest.raises(ValidationError):
        PatchArtifact(plan_id="p", diff_path="diff", diff_sha256="A" * 64,
                      files_changed=[], lines_added=0, lines_removed=0)
    with pytest.raises(ValidationError, match="NUL"):
        PatchArtifact(plan_id="p", diff_path="bad\x00path", diff_sha256=SHA,
                      files_changed=["x.py"], lines_added=0, lines_removed=0)


@pytest.mark.parametrize("model", all_model_samples())
def test_every_model_round_trips_json(model: object) -> None:
    restored = type(model).model_validate_json(model.model_dump_json())
    assert restored == model


def test_patch_edit_preserves_replacement_whitespace_through_json() -> None:
    edit = PatchEdit(file="src/main.py", start_line=1, end_line=1,
                     expected_original_sha256=SHA, new_text="    x = 1\n")
    assert edit.new_text == "    x = 1\n"
    assert type(edit).model_validate_json(edit.model_dump_json()).new_text == "    x = 1\n"
    assert PatchEdit(file="src/main.py", start_line=1, end_line=1,
                     expected_original_sha256=SHA, new_text="\tpass").new_text == "\tpass"


@pytest.mark.parametrize(
    ("model_type", "data"),
    [
        (ModuleError, {"code": "E1", "message": "x", "recoverable": True, "extra": 1}),
        (RunRequest, {"repo_path": "repo", "extra": 1}),
        (RunStatus, {"run_id": "r", "state": "IDLE", "updated_at": NOW, "extra": 1}),
        (Finding, {"id": "f", "tool": "ruff", "rule_id": "X", "file": "x.py", "line": 1, "severity": "LOW", "message": "m", "evidence": "e", "status": "CONFIRMED", "extra": 1}),
        (Observation, {"run_id": "r", "text": "x", "severity": "INFO", "extra": 1}),
    ],
)
def test_models_forbid_unknown_fields(model_type: type, data: dict) -> None:
    with pytest.raises(ValidationError) as error:
        model_type.model_validate(data)
    assert any(item["type"] == "extra_forbidden" and item["loc"][-1] == "extra"
               for item in error.value.errors())


@pytest.mark.parametrize(
    "value",
    ["", " ", "../x", "a/../b", "/abs", "C:\\x", "C:/x", "\\\\server\\share", "a\x00b", "a//b",
     "./.env", "a/./b", ".env.", "a /b", "file ", ".env::$DATA", "a:b", "CON", "aux.py", "src/NUL.txt",
     "PRN.log", "COM1.txt", "LPT9", "con.txt"],
)
def test_safe_relative_path_rejects_unsafe_values(value: str) -> None:
    with pytest.raises(ValidationError):
        RepositoryContext(root="repo", files=[value], test_files=[], manifests=[], import_graph={}, skipped=[], warnings=[])


def test_safe_relative_path_normalizes_windows_separators() -> None:
    context = RepositoryContext(
        root="repo", files=[r"a\b\c.py"], test_files=[], manifests=[],
        import_graph={}, skipped=[], warnings=[],
    )
    assert context.files == ["a/b/c.py"]


@pytest.mark.parametrize("value", ["src/main.py", "a/b/c.py", ".env", ".github/workflows/ci.yml"])
def test_safe_relative_path_accepts_canonical_paths(value: str) -> None:
    context = RepositoryContext(root="repo", files=[value], test_files=[], manifests=[], import_graph={}, skipped=[], warnings=[])
    assert context.files == [value]


@pytest.mark.parametrize("value", ["", " ", ".", "..", "has space", "x" * 65, "x/y", "-rf", "--upload-pack",
                                    "a..b", "run.lock", "run.", ".hidden", "...", "CON", "NUL"])
def test_safe_identifier_rejects_invalid_values(value: str) -> None:
    with pytest.raises(ValidationError):
        TypeAdapter(SafeId).validate_python(value)


def test_safe_identifier_accepts_safe_ascii() -> None:
    for value in ("run-1", "plan-1", "finding-1", "request-1", "run_1-A.b"):
        assert TypeAdapter(SafeId).validate_python(value) == value


def test_datetime_must_be_aware_and_is_normalized_to_utc() -> None:
    with pytest.raises(ValidationError, match="timezone-aware"):
        RunStatus(run_id="run-1", state=RunState.IDLE, updated_at=datetime(2025, 1, 1))
    local_offset = timezone(timedelta(hours=5))
    status = RunStatus(run_id="run-1", state=RunState.IDLE, current_plan_id=None,
                       updated_at=datetime(2025, 1, 1, tzinfo=local_offset), error=None,
                       llm_calls_remaining=None)
    assert status.updated_at.utcoffset() == timedelta(0)


def test_run_status_optional_fields_default_to_none() -> None:
    status = RunStatus(run_id="run-1", state=RunState.IDLE, updated_at=NOW)
    assert status.current_plan_id is None
    assert status.error is None
    assert status.llm_calls_remaining is None
    assert status.stop_requested is False


def test_finding_confirmation_rules() -> None:
    with pytest.raises(ValidationError, match="non-empty evidence"):
        Finding(id="f", tool="ruff", rule_id="X", file="x.py", line=1, severity="LOW",
                message="m", evidence=" ", status="CONFIRMED")
    with pytest.raises(ValidationError, match="cannot be CONFIRMED"):
        Finding(id="f", tool="llm", rule_id="X", file="x.py", line=1, severity="LOW",
                message="m", evidence="proof", status="CONFIRMED", source="LLM")
    assert sample_finding(FindingStatus.POTENTIAL).evidence == ""
    assert sample_finding(FindingStatus.UNVERIFIED).status is FindingStatus.UNVERIFIED


@pytest.mark.parametrize("overrides", [{"exit_code": 1}, {"timed_out": True}])
def test_passed_verification_requires_zero_exit_and_no_timeout(overrides: dict) -> None:
    values = {
        "plan_id": "p",
        "attempt": 1,
        "command": ["pytest", "-q"],
        "exit_code": 0,
        "passed": True,
        "status": CheckStatus.PASSED,
        "duration_seconds": 0.0,
        "output_excerpt": "",
    }
    values.update(overrides)
    with pytest.raises(ValidationError):
        VerificationResult(**values)


def test_observation_cannot_be_marked_verified() -> None:
    with pytest.raises(ValidationError):
        Observation(run_id="r", text="x", severity="LOW", verified=True)


@pytest.mark.parametrize("key", ["Prompt", "API_KEY", "source_code", "password", "sourceCode",
                                  "Access-Token", "raw_output"])
def test_audit_payload_rejects_sensitive_keys(key: str) -> None:
    with pytest.raises(ValidationError, match=key):
        AuditEvent(run_id="r", seq=0, type="RUN_CREATED", timestamp=NOW, payload={key: "hidden"})


def test_audit_payload_size_and_string_limits() -> None:
    with pytest.raises(ValidationError, match="serialized bytes"):
        AuditEvent(run_id="r", seq=0, type="RUN_CREATED", timestamp=NOW,
                   payload={f"note_{index}": "x" * 480 for index in range(10)})
    with pytest.raises(ValidationError, match="500 characters"):
        AuditEvent(run_id="r", seq=0, type="RUN_CREATED", timestamp=NOW,
                   payload={"note": "x" * 501})
    with pytest.raises(ValidationError, match="finite JSON"):
        AuditEvent(run_id="r", seq=0, type="RUN_CREATED", timestamp=NOW,
                   payload={"measurement": float("nan")})
    event = AuditEvent(run_id="r", seq=0, type="RUN_CREATED", timestamp=NOW,
                       payload={"state": "IDLE", "count": 1})
    assert event.payload["state"] == "IDLE"
    assert event.payload["count"] == 1
    AuditEvent(run_id="r", seq=0, type="RUN_CREATED", timestamp=NOW,
               payload={"plan_id": "p", "token_count": 1, "monkey": "ok"})
    for key in ("prompt_text", "File-Content"):
        with pytest.raises(ValidationError, match=key):
            AuditEvent(run_id="r", seq=0, type="RUN_CREATED", timestamp=NOW, payload={key: "x"})
    for value in ("before\nafter", "before\rafter"):
        with pytest.raises(ValidationError, match="newlines"):
            AuditEvent(run_id="r", seq=0, type="RUN_CREATED", timestamp=NOW, payload={"note": value})


def test_patch_edit_and_proposal_rules() -> None:
    base = {
        "file": "src/a.py",
        "start_line": 2,
        "end_line": 2,
        "expected_original_sha256": SHA,
        "new_text": "replacement",
    }
    with pytest.raises(ValidationError):
        PatchEdit(**{**base, "start_line": 0})
    with pytest.raises(ValidationError):
        PatchEdit(**{**base, "start_line": 3, "end_line": 2})
    with pytest.raises(ValidationError):
        PatchEdit(**{**base, "expected_original_sha256": "A" * 64})
    edit = PatchEdit(**base)
    rejected = PatchProposal(plan_id="p", edits=[edit], source="RULE_BASED", rejection_reason="hash mismatch")
    assert rejected.validated is False
    with pytest.raises(ValidationError):
        PatchProposal(plan_id="p", edits=[edit], source="RULE_BASED", validated=True, rejection_reason="x")
    with pytest.raises(ValidationError):
        PatchProposal(plan_id="p", edits=[], source="RULE_BASED")
    with pytest.raises(ValidationError):
        PatchEdit(**{**base, "new_text": "x" * 8001})
    with pytest.raises(ValidationError):
        PatchProposal(plan_id="p", edits=[edit] * 21, source="RULE_BASED")


def test_patch_proposal_rejects_overlapping_ranges_only() -> None:
    first = PatchEdit(file="src/a.py", start_line=1, end_line=3,
                      expected_original_sha256=SHA, new_text="a")
    overlap = PatchEdit(file="src/a.py", start_line=3, end_line=4,
                        expected_original_sha256=SHA, new_text="b")
    with pytest.raises(ValidationError, match="overlapping line ranges"):
        PatchProposal(plan_id="p", edits=[first, overlap], source="RULE_BASED")
    adjacent = PatchEdit(file="src/a.py", start_line=4, end_line=5,
                         expected_original_sha256=SHA, new_text="c")
    other_file = PatchEdit(file="src/b.py", start_line=1, end_line=3,
                           expected_original_sha256=SHA, new_text="d")
    assert len(PatchProposal(plan_id="p", edits=[first, adjacent], source="RULE_BASED").edits) == 2
    assert len(PatchProposal(plan_id="p", edits=[first, other_file], source="RULE_BASED").edits) == 2


@pytest.mark.parametrize("branch", ["", "../bad", "a//b", ".hidden", "a/.hidden", "a.lock", "a/b.lock", "a/", "a.", "a ", "x" * 129])
def test_plan_execution_rejects_unsafe_branch_refs(branch: str) -> None:
    with pytest.raises(ValidationError, match="safe git ref"):
        PlanExecutionRecord(plan_id="p", worktree_path="C:/tmp/wt", base_commit="a" * 40, branch=branch)


def test_plan_execution_accepts_branch_and_rejects_nul_worktree() -> None:
    record = PlanExecutionRecord(plan_id="p", worktree_path="C:/tmp/wt", base_commit="a" * 40,
                                 branch="archiguard/run-1")
    assert record.branch == "archiguard/run-1"
    with pytest.raises(ValidationError, match="NUL"):
        PlanExecutionRecord(plan_id="p", worktree_path="bad\x00path", base_commit="a" * 40, branch="safe")


def test_text_limits_reject_oversized_messages_evidence_and_excerpts() -> None:
    with pytest.raises(ValidationError):
        ModuleError(code="E", message="x" * 2001, recoverable=False)
    with pytest.raises(ValidationError):
        Finding(id="f", tool="ruff", rule_id="X", file="x.py", line=1, severity="LOW",
                message="m", evidence="x" * 8001, status="POTENTIAL")
    with pytest.raises(ValidationError):
        VerificationResult(plan_id="p", attempt=1, command=["pytest"], exit_code=0,
                           passed=True, status=CheckStatus.PASSED, duration_seconds=0,
                           output_excerpt="x" * 4001)


def test_all_free_text_fields_have_size_limits() -> None:
    with pytest.raises(ValidationError, match="description"):
        RepairPlan(id="p", finding_ids=["f"], files=["x.py"], strategy="RULE_BASED",
                   description="x" * 2001, risk="LOW")
    with pytest.raises(ValidationError, match="reason"):
        PolicyDecision(plan_id="p", verdict="ALLOW", rule_hit="R", reason="x" * 2001)
    with pytest.raises(ValidationError, match="comment"):
        ApprovalRecord(plan_id="p", decision="APPROVED", decided_by="user", decided_at=NOW, comment="x" * 2001)
    with pytest.raises(ValidationError, match="proof"):
        RollbackRecord(plan_id="p", trigger="failure", changed_files=[], proof="x" * 4001,
                       success=True, finished_at=NOW, diff_empty=True, user_tree_unchanged=True)
    ctx_base = {"root": "repo", "files": [], "test_files": [], "manifests": [],
                "import_graph": {}, "skipped": [], "warnings": []}
    with pytest.raises(ValidationError, match="skipped"):
        RepositoryContext(**{**ctx_base, "skipped": ["x" * 2001]})
    with pytest.raises(ValidationError, match="warnings"):
        RepositoryContext(**{**ctx_base, "warnings": ["x" * 2001]})
    report = sample_report().model_dump()
    for field in ("failed_operations", "not_attempted", "security_observations", "limitations"):
        with pytest.raises(ValidationError, match=field):
            RunReport.model_validate({**report, field: ["x" * 2001]})


def test_run_report_rules() -> None:
    with pytest.raises(ValidationError, match="limitations"):
        RunReport.model_validate({**sample_report().model_dump(), "limitations": [" "]})
    with pytest.raises(ValidationError, match="only CONFIRMED"):
        RunReport.model_validate({
            **sample_report().model_dump(),
            "confirmed_findings": [sample_finding(FindingStatus.POTENTIAL).model_dump()],
        })
    with pytest.raises(ValidationError, match="final_state"):
        RunReport.model_validate({**sample_report().model_dump(), "final_state": "POLICY"})
    assert sample_report().patches == []
    assert sample_report().tool_runs == []
    assert sample_report().injection_alerts == []


def test_run_report_requires_finished_at_not_before_started() -> None:
    report_data = sample_report().model_dump()
    with pytest.raises(ValidationError, match="finished_at"):
        RunReport.model_validate({**report_data, "finished_at": None})
    with pytest.raises(ValidationError, match="finished_at must be greater"):
        RunReport.model_validate({**report_data, "finished_at": NOW - timedelta(seconds=1)})


def test_run_report_patch_artifacts_must_reference_existing_plans() -> None:
    report = full_repair_report().model_dump()
    report["patches"] = [PatchArtifact(plan_id="missing", diff_path="d.diff", diff_sha256=SHA,
                                      files_changed=["src/main.py"], lines_added=1, lines_removed=0).model_dump()]
    with pytest.raises(ValidationError, match="patches must refer to an existing plan"):
        RunReport.model_validate(report)


def test_run_report_accepts_patch_for_known_plan() -> None:
    report = full_repair_report().model_dump()
    patch_artifact = PatchArtifact(plan_id="plan-success", diff_path="artifacts/patch.diff", diff_sha256=SHA,
                                   files_changed=["src/main.py"], lines_added=1, lines_removed=0)
    report["patches"] = [patch_artifact.model_dump()]
    assert RunReport.model_validate(report).patches == [patch_artifact]


def _validate_report_update(report: RunReport, **updates: object) -> RunReport:
    data = report.model_dump()
    data.update(updates)
    return RunReport.model_validate(data)


def test_run_report_accepts_safe_success_and_rollback() -> None:
    report = full_repair_report()
    assert [execution.status.value for execution in report.executions] == ["SUCCEEDED", "FAILED_ROLLED_BACK"]


def test_run_report_rejects_duplicate_finding_ids() -> None:
    report = full_repair_report()
    with pytest.raises(ValidationError, match="finding ids must be unique"):
        _validate_report_update(report, potential_findings=[sample_finding(FindingStatus.POTENTIAL)])


def test_run_report_rejects_duplicate_plan_ids() -> None:
    report = full_repair_report()
    with pytest.raises(ValidationError, match="plan ids must be unique"):
        _validate_report_update(report, plans=[*report.plans, report.plans[0]])


def test_run_report_plans_must_reference_confirmed_findings() -> None:
    report = full_repair_report()
    plans = [plan.model_dump() for plan in report.plans]
    plans[0]["finding_ids"] = ["missing"]
    with pytest.raises(ValidationError, match="only confirmed finding ids"):
        _validate_report_update(report, plans=plans)


def test_run_report_related_records_must_reference_existing_plans() -> None:
    report = full_repair_report()
    results = [result.model_dump() for result in report.test_results]
    results[0]["plan_id"] = "missing"
    with pytest.raises(ValidationError, match="test_results must refer"):
        _validate_report_update(report, test_results=results)


def test_run_report_succeeded_execution_requires_passed_verification() -> None:
    report = full_repair_report()
    results = [result.model_dump() for result in report.test_results]
    results[0].update(passed=False, status=CheckStatus.FAILED, exit_code=1)
    with pytest.raises(ValidationError, match="requires a passed verification"):
        _validate_report_update(report, test_results=results)


def test_run_report_failed_rollback_requires_successful_proof() -> None:
    report = full_repair_report()
    rollbacks = [rollback.model_dump() for rollback in report.rollbacks]
    rollbacks[0].update(success=False, proof="")
    with pytest.raises(ValidationError, match="requires successful rollback proof"):
        _validate_report_update(report, rollbacks=rollbacks)


def test_run_report_active_execution_requires_allow_or_approval() -> None:
    report = full_repair_report()
    executions = [execution.model_dump() for execution in report.executions]
    executions[0]["status"] = "APPLYING"
    with pytest.raises(ValidationError, match="requires ALLOW or NEED_APPROVAL plus APPROVED"):
        _validate_report_update(report, executions=executions, policy_decisions=[])


def test_run_report_blocked_plan_cannot_have_active_execution() -> None:
    report = full_repair_report()
    decisions = [decision.model_dump() for decision in report.policy_decisions]
    decisions.append(PolicyDecision(plan_id="plan-success", verdict="BLOCK", rule_hit="BLOCK", reason="blocked").model_dump())
    with pytest.raises(ValidationError, match="blocked or denied plan"):
        _validate_report_update(report, policy_decisions=decisions)


def test_completed_report_cannot_have_in_progress_execution() -> None:
    report = full_repair_report()
    executions = [execution.model_dump() for execution in report.executions]
    executions[0]["status"] = "APPLYING"
    with pytest.raises(ValidationError, match="COMPLETED report must not contain"):
        _validate_report_update(report, executions=executions)


def test_audit_event_type_is_exact() -> None:
    expected = {
        "RUN_CREATED", "RUN_STARTED", "RUN_REJECTED_DIRTY_REPO", "DISCOVERY_COMPLETED",
        "ANALYSIS_COMPLETED", "FINDING_VERIFIED", "PLAN_CREATED", "POLICY_DECISION",
        "APPROVAL_REQUIRED", "APPROVAL_GRANTED", "APPROVAL_DENIED", "PROMPT_INJECTION_DETECTED",
        "PATCH_APPLIED", "WORKTREE_CREATED", "WORKTREE_REMOVED", "BASELINE_COLLECTED",
        "PROMPT_INJECTION_BLOCKED",
        "REPAIR_STARTED", "PATCH_REJECTED", "TEST_STARTED", "TEST_PASSED", "TEST_FAILED",
        "RETRY_STARTED", "ROLLBACK_STARTED", "ROLLBACK_COMPLETED", "ROLLBACK_FAILED",
        "RUN_STOP_REQUESTED", "RUN_STOPPED", "RUN_FAILED", "RUN_COMPLETED",
        "LLM_REQUEST_BLOCKED", "LLM_REQUEST_SENT", "LLM_RESPONSE_ACCEPTED",
        "LLM_RESPONSE_REJECTED", "LLM_CALL_FAILED", "LLM_LIMIT_REACHED",
        "LLM_FALLBACK_USED", "OBSERVATION_RECORDED",
    }
    assert {member.value for member in AuditEventType} == expected


def test_state_transition_table_is_exact_and_terminal_states_are_closed() -> None:
    expected = {
        RunState.IDLE: {RunState.INITIALIZING},
        RunState.INITIALIZING: {RunState.REPOSITORY_DISCOVERY, RunState.FAILED, RunState.STOPPED},
        RunState.REPOSITORY_DISCOVERY: {RunState.ANALYZING, RunState.FAILED, RunState.STOPPED},
        RunState.ANALYZING: {RunState.VERIFYING_FINDINGS, RunState.FAILED, RunState.STOPPED},
        RunState.VERIFYING_FINDINGS: {RunState.PRIORITIZING, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED},
        RunState.PRIORITIZING: {RunState.PLANNING, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED},
        RunState.PLANNING: {RunState.POLICY, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED},
        RunState.POLICY: {RunState.WAITING_FOR_APPROVAL, RunState.APPLYING_FIX, RunState.POLICY, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED},
        RunState.WAITING_FOR_APPROVAL: {RunState.APPLYING_FIX, RunState.POLICY, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED},
        RunState.APPLYING_FIX: {RunState.TESTING, RunState.ROLLING_BACK, RunState.FAILED, RunState.STOPPED},
        RunState.TESTING: {RunState.RECOVERING, RunState.ROLLING_BACK, RunState.POLICY, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED},
        RunState.RECOVERING: {RunState.APPLYING_FIX, RunState.ROLLING_BACK, RunState.FAILED, RunState.STOPPED},
        RunState.ROLLING_BACK: {RunState.POLICY, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED},
        RunState.COMPLETED: set(),
        RunState.FAILED: set(),
        RunState.STOPPED: set(),
    }
    assert {state: set(next_states) for state, next_states in ALLOWED_TRANSITIONS.items()} == expected
    assert TERMINAL_STATES == {RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}
    assert all(ALLOWED_TRANSITIONS[state] == frozenset() for state in TERMINAL_STATES)
    with pytest.raises(TypeError):
        ALLOWED_TRANSITIONS[RunState.TESTING] = frozenset()  # type: ignore[index]
    nonterminal = set(RunState) - TERMINAL_STATES - {RunState.IDLE}
    assert all(can_transition(state, RunState.STOPPED) for state in nonterminal)
    assert all(can_transition(state, RunState.FAILED) for state in nonterminal)
    self_loops = [state for state, targets in ALLOWED_TRANSITIONS.items() if state in targets]
    assert self_loops == [RunState.POLICY]
    assert can_transition(RunState.TESTING, RunState.ROLLING_BACK)


@pytest.mark.parametrize(
    ("src", "dst"),
    [
        (RunState.IDLE, RunState.APPLYING_FIX),
        (RunState.TESTING, RunState.APPLYING_FIX),
        (RunState.WAITING_FOR_APPROVAL, RunState.TESTING),
        (RunState.COMPLETED, RunState.IDLE),
        (RunState.STOPPED, RunState.INITIALIZING),
        (RunState.ANALYZING, RunState.COMPLETED),
        (RunState.APPLYING_FIX, RunState.COMPLETED),
        (RunState.ROLLING_BACK, RunState.APPLYING_FIX),
    ],
)
def test_invalid_transitions_return_false(src: RunState, dst: RunState) -> None:
    assert not can_transition(src, dst)
