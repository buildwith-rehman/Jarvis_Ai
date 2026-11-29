"""Strict shared contracts for JARVIS AI modules.

These models contain validation and serialization rules only. They do not
perform discovery, policy evaluation, I/O, or repair work.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from enum import Enum
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    TypeAdapter,
    ValidationError,
    field_validator,
    model_validator,
)

# Shared limits keep independently developed modules on the same contract.
MAX_MESSAGE_CHARS = 2000
MAX_EVIDENCE_CHARS = 8000
MAX_EXCERPT_CHARS = 4000
MAX_PAYLOAD_BYTES = 4096
MAX_EDITS_PER_PLAN = 20
MAX_EDIT_TEXT_CHARS = 8000


def _normalize_safe_rel_path(value: str) -> str:
    """Normalize a repo-relative path and reject traversal/platform roots."""
    if "\x00" in value:
        raise ValueError("path must not contain a NUL character")
    normalized = value.replace("\\", "/")
    if not normalized:
        raise ValueError("path must not be empty")
    if normalized.startswith("/"):
        raise ValueError("path must be relative and must not be UNC")
    if re.match(r"^[A-Za-z]:(?:/|$)", normalized):
        raise ValueError("path must not be a Windows drive path")
    segments = normalized.split("/")
    if any(segment == "" for segment in segments):
        raise ValueError("path must not contain empty segments")
    if any(segment == ".." for segment in segments):
        raise ValueError("path must not contain a '..' segment")
    if any(segment == "." for segment in segments):
        raise ValueError("path must not contain a '.' segment")
    if ":" in normalized:
        raise ValueError("path must not contain ':'")
    if any(segment.endswith((".", " ")) for segment in segments):
        raise ValueError("path segments must not end with a dot or space")
    devices = {"con", "prn", "aux", "nul"}
    devices.update(f"com{number}" for number in range(1, 10))
    devices.update(f"lpt{number}" for number in range(1, 10))
    for segment in segments:
        base_name = segment.split(".", 1)[0].casefold()
        if base_name in devices:
            raise ValueError("path must not contain a Windows device name")
    return normalized


def _validate_safe_id(value: str) -> str:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", value):
        raise ValueError("identifier must be 1-64 letters, digits, underscore, dot, or hyphen")
    if ".." in value or value.endswith(".") or value.casefold().endswith(".lock"):
        raise ValueError("identifier must not contain '..' or end with '.' or '.lock'")
    devices = {"con", "prn", "aux", "nul"}
    devices.update(f"com{number}" for number in range(1, 10))
    devices.update(f"lpt{number}" for number in range(1, 10))
    if value.split(".", 1)[0].casefold() in devices:
        raise ValueError("identifier must not be a Windows device name")
    return value


def _reject_path_segments_ending_in_space(value: object) -> object:
    """Catch trailing segment spaces before the shared model config strips them."""
    if isinstance(value, str):
        segments = value.replace("\\", "/").split("/")
        if any(segment.endswith(" ") for segment in segments):
            raise ValueError("path segments must not end with a space")
    return value


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("datetime must be timezone-aware")
    return value.astimezone(UTC)


SafeRelPath = Annotated[
    str,
    BeforeValidator(_reject_path_segments_ending_in_space),
    AfterValidator(_normalize_safe_rel_path),
]
SafeId = Annotated[str, AfterValidator(_validate_safe_id)]
UtcDateTime = Annotated[datetime, AfterValidator(_as_utc)]
_SAFE_REL_PATH_ADAPTER = TypeAdapter(SafeRelPath)


def is_safe_rel_path(value: str) -> bool:
    """Return whether value satisfies the SafeRelPath contract without raising."""
    try:
        _SAFE_REL_PATH_ADAPTER.validate_python(value)
    except ValidationError:
        return False
    return True


class ContractModel(BaseModel):
    """Base contract with the same strict object rules for every schema."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class RunState(str, Enum):
    IDLE = "IDLE"
    INITIALIZING = "INITIALIZING"
    REPOSITORY_DISCOVERY = "REPOSITORY_DISCOVERY"
    ANALYZING = "ANALYZING"
    VERIFYING_FINDINGS = "VERIFYING_FINDINGS"
    PRIORITIZING = "PRIORITIZING"
    PLANNING = "PLANNING"
    POLICY = "POLICY"
    WAITING_FOR_APPROVAL = "WAITING_FOR_APPROVAL"
    APPLYING_FIX = "APPLYING_FIX"
    TESTING = "TESTING"
    RECOVERING = "RECOVERING"
    ROLLING_BACK = "ROLLING_BACK"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    STOPPED = "STOPPED"


class FindingStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    POTENTIAL = "POTENTIAL"
    UNVERIFIED = "UNVERIFIED"


class FindingSource(str, Enum):
    TOOL = "TOOL"
    LLM = "LLM"


class Confidence(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class FixApplicability(str, Enum):
    NONE = "NONE"
    SAFE = "SAFE"
    UNSAFE = "UNSAFE"


class PolicyStage(str, Enum):
    PLAN = "PLAN"
    PATCH = "PATCH"


class CheckStatus(str, Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"
    STOPPED = "STOPPED"
    UNAVAILABLE = "UNAVAILABLE"


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class PolicyVerdict(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    NEED_APPROVAL = "NEED_APPROVAL"


class ApprovalDecision(str, Enum):
    APPROVED = "APPROVED"
    DENIED = "DENIED"


class RepairStrategy(str, Enum):
    RULE_BASED = "RULE_BASED"
    LLM_PATCH = "LLM_PATCH"


class PlanStatus(str, Enum):
    PENDING = "PENDING"
    BLOCKED = "BLOCKED"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    DENIED = "DENIED"
    APPLYING = "APPLYING"
    TESTING = "TESTING"
    SUCCEEDED = "SUCCEEDED"
    FAILED_ROLLED_BACK = "FAILED_ROLLED_BACK"
    REQUIRES_ATTENTION = "REQUIRES_ATTENTION"
    NOT_ATTEMPTED = "NOT_ATTEMPTED"


class AuditEventType(str, Enum):
    """PROMPT_INJECTION_DETECTED is a scanner hit; PROMPT_INJECTION_BLOCKED means action was taken."""

    RUN_CREATED = "RUN_CREATED"
    RUN_STARTED = "RUN_STARTED"
    RUN_REJECTED_DIRTY_REPO = "RUN_REJECTED_DIRTY_REPO"
    DISCOVERY_COMPLETED = "DISCOVERY_COMPLETED"
    ANALYSIS_COMPLETED = "ANALYSIS_COMPLETED"
    FINDING_VERIFIED = "FINDING_VERIFIED"
    PLAN_CREATED = "PLAN_CREATED"
    POLICY_DECISION = "POLICY_DECISION"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    APPROVAL_GRANTED = "APPROVAL_GRANTED"
    APPROVAL_DENIED = "APPROVAL_DENIED"
    PROMPT_INJECTION_DETECTED = "PROMPT_INJECTION_DETECTED"
    PATCH_APPLIED = "PATCH_APPLIED"
    WORKTREE_CREATED = "WORKTREE_CREATED"
    WORKTREE_REMOVED = "WORKTREE_REMOVED"
    BASELINE_COLLECTED = "BASELINE_COLLECTED"
    PROMPT_INJECTION_BLOCKED = "PROMPT_INJECTION_BLOCKED"
    REPAIR_STARTED = "REPAIR_STARTED"
    PATCH_REJECTED = "PATCH_REJECTED"
    TEST_STARTED = "TEST_STARTED"
    TEST_PASSED = "TEST_PASSED"
    TEST_FAILED = "TEST_FAILED"
    RETRY_STARTED = "RETRY_STARTED"
    ROLLBACK_STARTED = "ROLLBACK_STARTED"
    ROLLBACK_COMPLETED = "ROLLBACK_COMPLETED"
    ROLLBACK_FAILED = "ROLLBACK_FAILED"
    RUN_STOP_REQUESTED = "RUN_STOP_REQUESTED"
    RUN_STOPPED = "RUN_STOPPED"
    RUN_FAILED = "RUN_FAILED"
    RUN_COMPLETED = "RUN_COMPLETED"
    LLM_REQUEST_BLOCKED = "LLM_REQUEST_BLOCKED"
    LLM_REQUEST_SENT = "LLM_REQUEST_SENT"
    LLM_RESPONSE_ACCEPTED = "LLM_RESPONSE_ACCEPTED"
    LLM_RESPONSE_REJECTED = "LLM_RESPONSE_REJECTED"
    LLM_CALL_FAILED = "LLM_CALL_FAILED"
    LLM_LIMIT_REACHED = "LLM_LIMIT_REACHED"
    LLM_FALLBACK_USED = "LLM_FALLBACK_USED"
    OBSERVATION_RECORDED = "OBSERVATION_RECORDED"


class ModuleError(ContractModel):
    code: str = Field(min_length=1, max_length=64)
    message: str = Field(max_length=MAX_MESSAGE_CHARS)
    recoverable: StrictBool


class RunBudget(ContractModel):
    max_plans: StrictInt = Field(default=10, ge=1, le=50)
    max_run_seconds: StrictInt = Field(default=900, ge=60, le=3600)
    tool_timeout_seconds: StrictInt = Field(default=60, ge=5, le=300)
    test_timeout_seconds: StrictInt = Field(default=120, ge=5, le=600)


class RunRequest(ContractModel):
    repo_path: str = Field(min_length=1, max_length=4096)
    allow_llm: StrictBool = False
    max_retries: StrictInt = Field(default=2, ge=0, le=5)
    budget: RunBudget = Field(default_factory=RunBudget)

    @field_validator("repo_path")
    @classmethod
    def validate_repo_path(cls, value: str) -> str:
        if not value:
            raise ValueError("repo_path must not be empty")
        if "\x00" in value:
            raise ValueError("repo_path must not contain a NUL character")
        return value


class RunStatus(ContractModel):
    run_id: SafeId
    state: RunState
    current_plan_id: SafeId | None = None
    attempt: StrictInt = Field(default=0, ge=0)
    updated_at: UtcDateTime
    error: ModuleError | None = None
    llm_enabled: StrictBool = False
    llm_calls_used: StrictInt = Field(default=0, ge=0)
    llm_calls_remaining: StrictInt | None = Field(default=None, ge=0)
    stop_requested: StrictBool = False


class RepositoryContext(ContractModel):
    root: str
    files: list[SafeRelPath]
    test_files: list[SafeRelPath]
    manifests: list[SafeRelPath]
    import_graph: dict[SafeRelPath, list[str]]
    skipped: list[Annotated[str, Field(max_length=MAX_MESSAGE_CHARS)]]
    warnings: list[Annotated[str, Field(max_length=MAX_MESSAGE_CHARS)]]


class Finding(ContractModel):
    id: SafeId
    tool: str = Field(min_length=1, max_length=32)
    rule_id: str = Field(min_length=1, max_length=64)
    file: SafeRelPath
    line: StrictInt = Field(ge=1)
    end_line: StrictInt | None = Field(default=None, ge=1)
    column: StrictInt | None = Field(default=None, ge=1)
    severity: Severity
    message: str = Field(max_length=MAX_MESSAGE_CHARS)
    evidence: str = Field(max_length=MAX_EVIDENCE_CHARS)
    status: FindingStatus
    source: FindingSource = FindingSource.TOOL
    confidence: Confidence | None = None
    fix_applicability: FixApplicability = FixApplicability.NONE
    verification_note: str = Field(default="", max_length=MAX_MESSAGE_CHARS)

    @model_validator(mode="after")
    def confirmed_finding_has_tool_evidence(self) -> Finding:
        if self.end_line is not None and self.end_line < self.line:
            raise ValueError("end_line must be greater than or equal to line")
        if self.status is FindingStatus.CONFIRMED:
            if not self.evidence.strip():
                raise ValueError("confirmed findings require non-empty evidence")
            if self.source is not FindingSource.TOOL:
                raise ValueError("LLM-sourced findings cannot be CONFIRMED")
        return self


class ToolRun(ContractModel):
    tool: str = Field(min_length=1, max_length=32)
    version: str | None
    command: list[StrictStr] = Field(min_length=1)
    exit_code: StrictInt | None
    timed_out: StrictBool = False
    duration_seconds: float = Field(ge=0, allow_inf_nan=False)
    error: ModuleError | None


class AnalysisResult(ContractModel):
    findings: list[Finding]
    tool_runs: list[ToolRun]


class RepairPlan(ContractModel):
    id: SafeId
    finding_ids: list[SafeId] = Field(min_length=1)
    files: list[SafeRelPath] = Field(min_length=1)
    strategy: RepairStrategy
    description: str = Field(max_length=MAX_MESSAGE_CHARS)
    risk: Severity
    priority: StrictInt = Field(default=0, ge=0, description="Lower priorities run first.")
    recipe_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("recipe_id", mode="before")
    @classmethod
    def recipe_id_is_not_whitespace_only(cls, value: object) -> object:
        if isinstance(value, str) and not value.strip():
            raise ValueError("recipe_id must not be empty or whitespace-only")
        return value

    @model_validator(mode="after")
    def rule_based_plan_has_recipe(self) -> RepairPlan:
        if self.strategy is RepairStrategy.RULE_BASED and (self.recipe_id is None or not self.recipe_id.strip()):
            raise ValueError("RULE_BASED plans require a non-empty recipe_id")
        return self


class PolicyDecision(ContractModel):
    plan_id: SafeId
    verdict: PolicyVerdict
    rule_hit: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)
    stage: PolicyStage = PolicyStage.PLAN


class ApprovalRecord(ContractModel):
    plan_id: SafeId
    decision: ApprovalDecision
    decided_by: str = Field(min_length=1, max_length=64)
    decided_at: UtcDateTime
    comment: str = Field(default="", max_length=MAX_MESSAGE_CHARS)


class PatchEdit(ContractModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=False)

    file: SafeRelPath
    start_line: StrictInt = Field(ge=1)
    end_line: StrictInt = Field(ge=1)
    expected_original_sha256: str = Field(
        pattern=r"^[0-9a-f]{64}$",
        description=(
            "SHA-256 of the raw bytes of lines start_line..end_line (inclusive) "
            "exactly as read from disk, including their line endings (CRLF is not normalized)."
        ),
    )
    new_text: str = Field(max_length=MAX_EDIT_TEXT_CHARS)

    @model_validator(mode="after")
    def end_line_is_not_before_start(self) -> PatchEdit:
        if self.end_line < self.start_line:
            raise ValueError("end_line must be greater than or equal to start_line")
        return self


class PatchProposal(ContractModel):
    plan_id: SafeId
    edits: list[PatchEdit] = Field(min_length=1, max_length=MAX_EDITS_PER_PLAN)
    source: RepairStrategy
    validated: StrictBool = Field(
        default=False,
        description="Advisory only; consumers must not trust this without validating the patch themselves.",
    )
    rejection_reason: str | None = None

    @model_validator(mode="after")
    def validated_patch_has_no_rejection_reason(self) -> PatchProposal:
        if self.validated and self.rejection_reason is not None:
            raise ValueError("validated proposals must not have a rejection_reason")
        by_file: dict[str, list[PatchEdit]] = {}
        for edit in self.edits:
            for previous in by_file.setdefault(edit.file, []):
                if edit.start_line <= previous.end_line and previous.start_line <= edit.end_line:
                    raise ValueError(f"edits for '{edit.file}' have overlapping line ranges")
            by_file[edit.file].append(edit)
        return self


class VerificationResult(ContractModel):
    plan_id: SafeId
    attempt: StrictInt = Field(ge=1)
    command: list[StrictStr] = Field(min_length=1)
    exit_code: StrictInt | None
    passed: StrictBool
    status: CheckStatus
    timed_out: StrictBool = False
    duration_seconds: float = Field(ge=0, allow_inf_nan=False)
    output_excerpt: str = Field(max_length=MAX_EXCERPT_CHARS)

    @field_validator("command")
    @classmethod
    def command_arguments_are_not_blank(cls, value: list[str]) -> list[str]:
        if any(not argument.strip() for argument in value):
            raise ValueError("command arguments must not be empty")
        return value

    @model_validator(mode="after")
    def status_matches_result_fields(self) -> VerificationResult:
        if self.status is CheckStatus.PASSED:
            if not self.passed or self.exit_code != 0 or self.timed_out:
                raise ValueError("PASSED requires passed=true, exit_code=0, and timed_out=false")
        elif self.passed:
            raise ValueError("passed=true is allowed only with status PASSED")
        if self.status is CheckStatus.FAILED and self.passed:
            raise ValueError("FAILED requires passed=false")
        if self.status is CheckStatus.TIMED_OUT and not self.timed_out:
            raise ValueError("TIMED_OUT requires timed_out=true")
        if self.status in {CheckStatus.STOPPED, CheckStatus.UNAVAILABLE} and (
            self.exit_code is not None or self.passed or self.timed_out
        ):
            raise ValueError(f"{self.status.value} requires exit_code=None, passed=false, and timed_out=false")
        return self


class RollbackRecord(ContractModel):
    plan_id: SafeId
    trigger: str = Field(min_length=1, max_length=64)
    changed_files: list[SafeRelPath]
    proof: str = Field(max_length=4000)
    success: StrictBool
    finished_at: UtcDateTime
    diff_empty: StrictBool
    user_tree_unchanged: StrictBool

    @model_validator(mode="after")
    def successful_rollback_has_both_proofs(self) -> RollbackRecord:
        if self.success and not (self.diff_empty and self.user_tree_unchanged):
            raise ValueError("successful rollback requires diff_empty and user_tree_unchanged")
        return self


class RunCreated(ContractModel):
    run_id: SafeId


class ApprovalRequest(ContractModel):
    plan_id: SafeId
    decision: ApprovalDecision
    decided_by: str = Field(min_length=1, max_length=64)
    comment: str = Field(default="", max_length=MAX_MESSAGE_CHARS)


class KillResult(ContractModel):
    run_id: SafeId
    state: RunState
    confirmed: StrictBool

    @model_validator(mode="after")
    def confirmed_means_stopped(self) -> KillResult:
        if self.confirmed and self.state is not RunState.STOPPED:
            raise ValueError("confirmed may be true only when state is STOPPED")
        return self


class RepoStateSnapshot(ContractModel):
    head_sha: str = Field(pattern=r"^[0-9A-Fa-f]{7,64}$")
    status_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    captured_at: UtcDateTime


class PlanExecutionRecord(ContractModel):
    plan_id: SafeId
    worktree_path: str = Field(min_length=1)
    base_commit: str = Field(pattern=r"^[0-9A-Fa-f]{7,64}$")
    branch: str
    status: PlanStatus = PlanStatus.PENDING
    changed_files: list[SafeRelPath] = Field(default_factory=list)
    attempts: StrictInt = Field(default=0, ge=0)
    repo_before: RepoStateSnapshot | None = None
    repo_after: RepoStateSnapshot | None = None

    @field_validator("worktree_path")
    @classmethod
    def worktree_path_has_no_nul(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("worktree_path must not contain a NUL character")
        return value

    @field_validator("branch", mode="before")
    @classmethod
    def branch_is_safe_git_ref(cls, value: object) -> object:
        if not isinstance(value, str):
            return value
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_./-]{0,127}", value):
            raise ValueError("branch must be a safe git ref")
        segments = value.split("/")
        if (
            ".." in value
            or "//" in value
            or value.endswith(("/", "."))
            or any(segment.startswith(".") or segment.casefold().endswith(".lock") for segment in segments)
        ):
            raise ValueError("branch must be a safe git ref")
        return value


class LLMCallRecord(ContractModel):
    """Audit metadata only; prompt and response text have no fields here."""

    run_id: SafeId
    request_id: SafeId
    purpose: str = Field(min_length=1, max_length=64)
    provider: str = Field(min_length=1, max_length=32)
    model: str = Field(min_length=1, max_length=64)
    prompt_sha256: str = Field(pattern=r"^[0-9A-Fa-f]{64}$")
    prompt_size_bytes: StrictInt = Field(ge=0)
    attempt: StrictInt = Field(ge=1)
    duration_seconds: float = Field(ge=0, allow_inf_nan=False)
    outcome: str = Field(min_length=1, max_length=32)
    policy_decision: str | None = None


class Observation(ContractModel):
    run_id: SafeId
    text: str = Field(max_length=MAX_MESSAGE_CHARS)
    severity: Severity
    source: FindingSource = FindingSource.LLM
    verified: Literal[False] = False


class InjectionAlert(ContractModel):
    file: SafeRelPath
    line: StrictInt | None = Field(ge=1)
    pattern_id: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=MAX_MESSAGE_CHARS)
    action: Literal["BLOCKED", "FLAGGED"]


class PatchArtifact(ContractModel):
    plan_id: SafeId
    diff_path: str = Field(min_length=1)
    diff_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    files_changed: list[SafeRelPath] = Field(min_length=1)
    lines_added: StrictInt = Field(ge=0)
    lines_removed: StrictInt = Field(ge=0)

    @field_validator("diff_path")
    @classmethod
    def diff_path_has_no_nul(cls, value: str) -> str:
        if "\x00" in value:
            raise ValueError("diff_path must not contain a NUL character")
        return value


_AUDIT_PAYLOAD_DENYLIST = frozenset(
    {
        "prompt", "snippet", "source", "source_code", "code", "content", "diff",
        "text", "api_key", "apikey", "key", "token", "secret", "password",
        "authorization", "stdout", "stderr", "rawoutput", "output", "newtext",
        "evidence", "accesstoken", "clientsecret", "passwd", "privatekey",
    }
)
_NORMALIZED_AUDIT_PAYLOAD_DENYLIST = frozenset(
    key.casefold().replace("_", "").replace("-", "")
    for key in _AUDIT_PAYLOAD_DENYLIST
)
_AUDIT_PAYLOAD_SENSITIVE_SUBSTRINGS = (
    "prompt", "snippet", "secret", "password", "passwd", "credential",
    "authorization", "sourcecode", "filecontent", "apikey", "privatekey",
)


class AuditEvent(ContractModel):
    run_id: SafeId
    seq: StrictInt = Field(ge=0)
    type: AuditEventType
    timestamp: UtcDateTime
    payload: dict[StrictStr, StrictStr | StrictInt | StrictFloat | StrictBool | None] = Field(default_factory=dict)

    @field_validator("payload", mode="before")
    @classmethod
    def payload_strings_have_no_newlines(cls, value: object) -> object:
        if isinstance(value, dict):
            for key, item in value.items():
                if isinstance(item, str) and ("\n" in item or "\r" in item):
                    raise ValueError(f"audit payload value for '{key}' must not contain newlines")
        return value

    @model_validator(mode="after")
    def audit_payload_is_safe_and_bounded(self) -> AuditEvent:
        for key, value in self.payload.items():
            # This denylist is a tripwire; real redaction belongs in the audit store.
            normalized_key = key.casefold().replace("_", "").replace("-", "")
            if normalized_key in _NORMALIZED_AUDIT_PAYLOAD_DENYLIST or any(
                sensitive in normalized_key for sensitive in _AUDIT_PAYLOAD_SENSITIVE_SUBSTRINGS
            ):
                raise ValueError(f"audit payload key '{key}' is not permitted")
            if isinstance(value, str):
                if "\n" in value or "\r" in value:
                    raise ValueError(f"audit payload value for '{key}' must not contain newlines")
                if len(value) > 500:
                    raise ValueError(f"audit payload value for '{key}' exceeds 500 characters")
        try:
            payload_json = json.dumps(
                self.payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            )
        except ValueError as exc:
            raise ValueError("audit payload values must be finite JSON values") from exc
        if len(payload_json.encode("utf-8")) > MAX_PAYLOAD_BYTES:
            raise ValueError(f"audit payload exceeds {MAX_PAYLOAD_BYTES} serialized bytes")
        return self


class RunReport(ContractModel):
    run_id: SafeId
    repo_path: str
    started_at: UtcDateTime
    finished_at: UtcDateTime
    final_state: RunState
    repository: RepositoryContext | None
    confirmed_findings: list[Finding]
    potential_findings: list[Finding]
    unverified_observations: list[Observation]
    policy_decisions: list[PolicyDecision]
    approvals: list[ApprovalRecord]
    plans: list[RepairPlan]
    executions: list[PlanExecutionRecord]
    test_results: list[VerificationResult]
    rollbacks: list[RollbackRecord]
    failed_operations: list[Annotated[str, Field(max_length=MAX_MESSAGE_CHARS)]]
    not_attempted: list[Annotated[str, Field(max_length=MAX_MESSAGE_CHARS)]]
    security_observations: list[Annotated[str, Field(max_length=MAX_MESSAGE_CHARS)]]
    limitations: list[Annotated[str, Field(max_length=MAX_MESSAGE_CHARS)]] = Field(min_length=1)
    llm_calls: list[LLMCallRecord]
    tool_runs: list[ToolRun] = Field(default_factory=list)
    injection_alerts: list[InjectionAlert] = Field(default_factory=list)
    patches: list[PatchArtifact] = Field(default_factory=list)

    @model_validator(mode="after")
    def report_buckets_and_terminal_state_are_consistent(self) -> RunReport:
        if any(finding.status is not FindingStatus.CONFIRMED for finding in self.confirmed_findings):
            raise ValueError("confirmed_findings may contain only CONFIRMED findings")
        if any(finding.status is not FindingStatus.POTENTIAL for finding in self.potential_findings):
            raise ValueError("potential_findings may contain only POTENTIAL findings")
        if not any(item.strip() for item in self.limitations):
            raise ValueError("limitations must contain at least one non-empty string")
        if self.final_state not in {RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}:
            raise ValueError("final_state must be COMPLETED, FAILED, or STOPPED")
        if self.finished_at < self.started_at:
            raise ValueError("finished_at must be greater than or equal to started_at")
        confirmed_ids = [finding.id for finding in self.confirmed_findings]
        potential_ids = [finding.id for finding in self.potential_findings]
        all_finding_ids = confirmed_ids + potential_ids
        if len(all_finding_ids) != len(set(all_finding_ids)):
            raise ValueError("finding ids must be unique across confirmed and potential findings")
        plan_ids = [plan.id for plan in self.plans]
        if len(plan_ids) != len(set(plan_ids)):
            raise ValueError("plan ids must be unique")
        confirmed_id_set = set(confirmed_ids)
        for plan in self.plans:
            if any(finding_id not in confirmed_id_set for finding_id in plan.finding_ids):
                raise ValueError(f"plan '{plan.id}' may reference only confirmed finding ids")
        plan_id_set = set(plan_ids)
        if any(patch.plan_id not in plan_id_set for patch in self.patches):
            raise ValueError("patches must refer to an existing plan")
        for group_name, records in (
            ("policy_decisions", self.policy_decisions),
            ("approvals", self.approvals),
            ("executions", self.executions),
            ("test_results", self.test_results),
            ("rollbacks", self.rollbacks),
        ):
            if any(record.plan_id not in plan_id_set for record in records):
                raise ValueError(f"{group_name} must refer to an existing plan")
        decisions_by_plan: dict[str, list[PolicyDecision]] = {}
        approvals_by_plan: dict[str, list[ApprovalRecord]] = {}
        for decision in self.policy_decisions:
            decisions_by_plan.setdefault(decision.plan_id, []).append(decision)
        for approval in self.approvals:
            approvals_by_plan.setdefault(approval.plan_id, []).append(approval)
        verifications_by_plan: dict[str, list[VerificationResult]] = {}
        for result in self.test_results:
            verifications_by_plan.setdefault(result.plan_id, []).append(result)
        rollbacks_by_plan: dict[str, list[RollbackRecord]] = {}
        for record in self.rollbacks:
            rollbacks_by_plan.setdefault(record.plan_id, []).append(record)
        active_statuses = {
            PlanStatus.APPLYING, PlanStatus.TESTING,
            PlanStatus.SUCCEEDED, PlanStatus.FAILED_ROLLED_BACK,
        }
        beyond_terminal_decisions = set(PlanStatus) - {
            PlanStatus.NOT_ATTEMPTED, PlanStatus.BLOCKED, PlanStatus.DENIED,
        }
        for execution in self.executions:
            plan_id = execution.plan_id
            if execution.status is PlanStatus.SUCCEEDED and not any(
                result.passed for result in verifications_by_plan.get(plan_id, [])
            ):
                raise ValueError(f"SUCCEEDED execution for plan '{plan_id}' requires a passed verification result")
            if execution.status is PlanStatus.FAILED_ROLLED_BACK and not any(
                rollback.success and rollback.proof.strip()
                for rollback in rollbacks_by_plan.get(plan_id, [])
            ):
                raise ValueError(f"FAILED_ROLLED_BACK execution for plan '{plan_id}' requires successful rollback proof")
            if execution.status in active_statuses:
                allowed_by_policy = any(
                    decision.verdict is PolicyVerdict.ALLOW
                    for decision in decisions_by_plan.get(plan_id, [])
                )
                approved = any(
                    decision.verdict is PolicyVerdict.NEED_APPROVAL
                    for decision in decisions_by_plan.get(plan_id, [])
                ) and any(
                    approval.decision is ApprovalDecision.APPROVED
                    for approval in approvals_by_plan.get(plan_id, [])
                )
                if not (allowed_by_policy or approved):
                    raise ValueError(f"execution for plan '{plan_id}' requires ALLOW or NEED_APPROVAL plus APPROVED")
            blocked = any(
                decision.verdict is PolicyVerdict.BLOCK
                for decision in decisions_by_plan.get(plan_id, [])
            )
            denied = any(
                approval.decision is ApprovalDecision.DENIED
                for approval in approvals_by_plan.get(plan_id, [])
            )
            if (blocked or denied) and execution.status in beyond_terminal_decisions:
                raise ValueError(f"blocked or denied plan '{plan_id}' must not have an active execution")
        if self.final_state is RunState.COMPLETED and any(
            execution.status in {PlanStatus.APPLYING, PlanStatus.TESTING, PlanStatus.AWAITING_APPROVAL}
            for execution in self.executions
        ):
            raise ValueError("COMPLETED report must not contain an in-progress execution")
        return self


# RETRY is not a state; retrying is represented by RECOVERING -> APPLYING_FIX.
TERMINAL_STATES = frozenset({RunState.COMPLETED, RunState.FAILED, RunState.STOPPED})

ALLOWED_TRANSITIONS = MappingProxyType({
    RunState.IDLE: frozenset({RunState.INITIALIZING}),
    RunState.INITIALIZING: frozenset({RunState.REPOSITORY_DISCOVERY, RunState.FAILED, RunState.STOPPED}),
    RunState.REPOSITORY_DISCOVERY: frozenset({RunState.ANALYZING, RunState.FAILED, RunState.STOPPED}),
    RunState.ANALYZING: frozenset({RunState.VERIFYING_FINDINGS, RunState.FAILED, RunState.STOPPED}),
    RunState.VERIFYING_FINDINGS: frozenset({RunState.PRIORITIZING, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}),
    RunState.PRIORITIZING: frozenset({RunState.PLANNING, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}),
    RunState.PLANNING: frozenset({RunState.POLICY, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}),
    RunState.POLICY: frozenset({RunState.WAITING_FOR_APPROVAL, RunState.APPLYING_FIX, RunState.POLICY, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}),
    RunState.WAITING_FOR_APPROVAL: frozenset({RunState.APPLYING_FIX, RunState.POLICY, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}),
    RunState.APPLYING_FIX: frozenset({RunState.TESTING, RunState.ROLLING_BACK, RunState.FAILED, RunState.STOPPED}),
    RunState.TESTING: frozenset({RunState.RECOVERING, RunState.ROLLING_BACK, RunState.POLICY, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}),
    RunState.RECOVERING: frozenset({RunState.APPLYING_FIX, RunState.ROLLING_BACK, RunState.FAILED, RunState.STOPPED}),
    RunState.ROLLING_BACK: frozenset({RunState.POLICY, RunState.COMPLETED, RunState.FAILED, RunState.STOPPED}),
    RunState.COMPLETED: frozenset(),
    RunState.FAILED: frozenset(),
    RunState.STOPPED: frozenset(),
})


def can_transition(src: RunState, dst: RunState) -> bool:
    """Return whether the single shared state-transition table allows a move."""
    return dst in ALLOWED_TRANSITIONS.get(src, frozenset())
