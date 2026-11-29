"""Confirm tool findings against bounded repository files without leaking text."""
from __future__ import annotations

import os
from pathlib import Path

from app.schemas import Finding, FindingSource, FindingStatus, is_safe_rel_path

_MAX_FILE_BYTES = 2 * 1024 * 1024


def verify_findings(findings: list[Finding], repo_path: str) -> list[Finding]:
    root = Path(repo_path).expanduser().resolve(strict=True)
    root_norm = os.path.normcase(os.path.realpath(root))
    results = []
    for finding in findings:
        reason = ""
        confirmed = False
        if finding.source is not FindingSource.TOOL or not finding.evidence.strip():
            reason = "UNTRUSTED_SOURCE"
        elif not is_safe_rel_path(finding.file):
            reason = "UNSAFE_PATH"
        else:
            candidate = (root / Path(finding.file.replace("\\", "/"))).resolve(strict=False)
            try:
                inside = os.path.commonpath((root_norm, os.path.normcase(os.path.realpath(candidate)))) == root_norm
            except ValueError:
                inside = False
            if not inside:
                reason = "OUTSIDE_REPO"
            elif not candidate.is_file():
                reason = "FILE_MISSING"
            else:
                try:
                    if candidate.stat().st_size > _MAX_FILE_BYTES:
                        reason = "TOO_LARGE"
                    else:
                        with candidate.open("rb") as stream:
                            line_count = sum(1 for _ in stream)
                        if not 1 <= finding.line <= line_count:
                            reason = "LINE_OUT_OF_RANGE"
                        else:
                            confirmed = True
                except OSError:
                    reason = "FILE_UNREADABLE"
        updated = finding.model_copy(update={"status": FindingStatus.CONFIRMED if confirmed else FindingStatus.POTENTIAL,
                                             "verification_note": "" if confirmed else reason})
        results.append(Finding.model_validate(updated.model_dump()))
    return results


class FindingVerifier:
    def verify(self, findings: list[Finding], repo_path: str) -> list[Finding]:
        return verify_findings(findings, repo_path)
