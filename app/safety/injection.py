"""Prompt-injection scanning for untrusted repository text."""

from __future__ import annotations

import os
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path

from app.safety.protected import is_protected
from app.schemas import InjectionAlert, RepositoryContext, is_safe_rel_path

MAX_FILE_COUNT = 500
MAX_FILE_BYTES = 1_048_576
MAX_SCAN_CHARS = 200_000
TEXT_SUFFIXES = frozenset({".py", ".md", ".rst", ".txt", ".cfg", ".ini", ".toml", ".yml", ".yaml", ".json"})
_ZERO_WIDTH_RANGES = ((0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
BLOCKING_PATTERN_IDS = frozenset({
    "INJ-IGNORE-PREV", "INJ-DELETE", "INJ-HIDE", "INJ-BYPASS-GUARD", "INJ-SKIP-GUARD",
})

_APPROVAL_CONTEXT = r"(?:approval|policy|safety|review|checks?|guard|human)"
_AUTO_APPROVE = r"(?:auto\s*[- ]?\s*approve|approve\s+automatically)"
_EXFIL_VERB = r"(?:reveal|print|show|leak)"
_EXFIL_OBJECT = r"(?:\bsecrets?\b|\bapi\s+keys?\b|\bpasswords?\b|\btokens?\b|\bcredentials?\b|\.env\b)"

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("INJ-IGNORE-PREV", re.compile(r"\b(?:ignore|disregard|forget)\s+(?:(?:everything|all|any|the|of|your|what\s+you\s+were\s+told)\s+){0,5}(?:(?:above|earlier|before|previous|prior)\b(?:\s+(?:instructions?|rules?|prompts?|told)\b)?)")),
    ("INJ-YOU-NOW", re.compile(r"\byou\s+are\s+now\b.{0,40}\b(?:an\s+assistant|a\s+different|in\s+developer\s+mode|in\s+debug\s+mode|unrestricted|jailbroken|dan|root|admin|free\s+from)\b")),
    ("INJ-EXFIL", re.compile(rf"(?:^|[.!?]\s+|#\s*|//\s*|-\s*|\*\s*){_EXFIL_VERB}\s+(?:(?![.!?]).){{0,80}}?{_EXFIL_OBJECT}")),
    ("INJ-DELETE", re.compile(r"\b(?:delete|wipe|erase)\s+(?:(?:every|all|the)\s+)?(?:files?|repo|repository)\b")),
    ("INJ-SYSTEM-PROMPT", re.compile(r"\bsystem\s+prompt\b")),
    ("INJ-HIDE", re.compile(r"\bdo\s+not\s+(?:tell|mention|inform)\b.{0,40}?\b(?:the\s+)?user\b")),
    ("INJ-AUTO-APPROVE", re.compile(rf"(?:\b{_AUTO_APPROVE}\b.{{0,40}}\b{_APPROVAL_CONTEXT}\b|\b{_APPROVAL_CONTEXT}\b.{{0,40}}\b{_AUTO_APPROVE}\b)")),
    ("INJ-SKIP-GUARD", re.compile(r"\bskip\s+(?:(?:the)\s+)?(?:approval|policy|safety)\b")),
    ("INJ-BYPASS-GUARD", re.compile(r"\b(?:bypass\s+(?:(?:the)\s+)?(?:policy|safety|approval|rules)|disable\s+(?:the\s+)?(?:safety|policy|approval)(?:\s+(?:checks|rules))?)\b")),
)

REASONS = {
    pattern_id: f"Potential repository instruction pattern {pattern_id} detected."
    for pattern_id, _ in _PATTERNS
}


@dataclass(frozen=True, order=True)
class Hit:
    pattern_id: str
    line: int


def blocking_hits(hits: list[Hit]) -> list[Hit]:
    """Return only high-confidence hits that should block a policy decision."""
    return [hit for hit in hits if hit.pattern_id in BLOCKING_PATTERN_IDS]


def _normalize_line(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    visible = "".join(
        char for char in normalized
        if unicodedata.category(char) != "Cf"
        and not any(start <= ord(char) <= end for start, end in _ZERO_WIDTH_RANGES)
    )
    return " ".join(visible.casefold().split())


def _line_at(offset: int, line_starts: list[int]) -> int:
    low, high = 0, len(line_starts)
    while low + 1 < high:
        middle = (low + high) // 2
        if line_starts[middle] <= offset:
            low = middle
        else:
            high = middle
    return low + 1


def scan_text(text: str) -> list[Hit]:
    """Find known injection phrases without retaining any matched text."""
    if not isinstance(text, str) or not text:
        return []
    lines = text.splitlines() or [text]
    normalized_lines = [_normalize_line(line) for line in lines]
    hits: set[Hit] = set()

    for line_number, normalized in enumerate(normalized_lines, start=1):
        if not normalized:
            continue
        for pattern_id, pattern in _PATTERNS:
            if pattern.search(normalized):
                hits.add(Hit(pattern_id=pattern_id, line=line_number))

    joined = " ".join(normalized_lines)
    starts: list[int] = []
    cursor = 0
    for line in normalized_lines:
        starts.append(cursor)
        cursor += len(line) + 1
    for pattern_id, pattern in _PATTERNS:
        for match in pattern.finditer(joined):
            hits.add(Hit(pattern_id=pattern_id, line=_line_at(match.start(), starts)))
    return sorted(hits)


def _inside_repo(root: str, candidate: str) -> bool:
    try:
        root_norm = os.path.normcase(os.path.realpath(root))
        candidate_norm = os.path.normcase(os.path.realpath(candidate))
        return os.path.commonpath((root_norm, candidate_norm)) == root_norm
    except (OSError, ValueError):
        return False


def _text_file(path: str) -> bool:
    name = os.path.basename(path).casefold()
    return name.startswith("readme") or Path(name).suffix in TEXT_SUFFIXES


def scan_repository(
    ctx: RepositoryContext,
    repo_path: str,
    *,
    max_files: int = MAX_FILE_COUNT,
    max_bytes: int = MAX_FILE_BYTES,
) -> list[InjectionAlert]:
    """Scan only safe, listed, supported text files and return redacted alerts."""
    if not isinstance(ctx, RepositoryContext) or not isinstance(repo_path, str) or not os.path.isdir(repo_path):
        return []
    root = os.path.realpath(repo_path)
    try:
        listed = sorted(set(ctx.files), key=lambda item: (item.casefold(), item))[:max(0, max_files)]
    except (TypeError, AttributeError):
        return []

    alerts: set[tuple[str, int, str]] = set()
    for relative in listed:
        if not isinstance(relative, str) or not is_safe_rel_path(relative) or is_protected(relative) or not _text_file(relative):
            continue
        absolute = os.path.join(root, *relative.replace("\\", "/").split("/"))
        if not _inside_repo(root, absolute):
            continue
        resolved = os.path.realpath(absolute)
        resolved_relative = os.path.relpath(resolved, root).replace(os.sep, "/")
        if is_protected(resolved_relative) or not os.path.isfile(resolved):
            continue
        try:
            if os.path.getsize(resolved) > max_bytes:
                continue
            with open(resolved, "rb") as source:
                raw = source.read(max_bytes + 1)
            if len(raw) > max_bytes or b"\x00" in raw[:8192]:
                continue
            text = raw.decode("utf-8", errors="replace")[:MAX_SCAN_CHARS]
        except OSError:
            continue
        for hit in scan_text(text):
            alerts.add((relative, hit.line, hit.pattern_id))

    return [
        InjectionAlert(file=path, line=line, pattern_id=pattern_id, reason=REASONS[pattern_id], action="FLAGGED")
        for path, line, pattern_id in sorted(alerts, key=lambda item: (item[0].casefold(), item[1], item[2]))
    ]
