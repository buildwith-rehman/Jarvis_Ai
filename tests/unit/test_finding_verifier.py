from pathlib import Path

from app.schemas import Finding, FindingSource, FindingStatus, Severity
from app.verification.finding_verifier import FindingVerifier, verify_findings


def _finding(path: str = "sample.py", line: int = 1, source=FindingSource.TOOL) -> Finding:
    return Finding(id="finding-1", tool="ruff", rule_id="F401", file=path, line=line,
                   severity=Severity.LOW, message="unused import", evidence='{"rule":"F401"}',
                   status=FindingStatus.UNVERIFIED, source=source)


def test_verifier_confirms_valid_file_and_never_mutates_input(tmp_path: Path) -> None:
    (tmp_path / "sample.py").write_text("import os\n", encoding="utf-8")
    original = _finding()
    result = verify_findings([original], str(tmp_path))
    assert len(result) == 1 and result[0].status is FindingStatus.CONFIRMED
    assert original.status is FindingStatus.UNVERIFIED
    assert FindingVerifier().verify([original], str(tmp_path)) == result


def test_verifier_returns_potential_with_reason_for_each_invalid_case(tmp_path: Path) -> None:
    (tmp_path / "sample.py").write_text("one\n", encoding="utf-8")
    cases = [(_finding("missing.py"), "FILE_MISSING"), (_finding("sample.py", 2), "LINE_OUT_OF_RANGE"),
             (_finding("sample.py", source=FindingSource.LLM), "UNTRUSTED_SOURCE")]
    outside = tmp_path.parent / "outside.py"
    outside.write_text("x\n", encoding="utf-8")
    try:
        (tmp_path / "link.py").symlink_to(outside)
    except OSError:
        pass
    else:
        cases.append((_finding("link.py"), "OUTSIDE_REPO"))
    for finding, note in cases:
        verified = verify_findings([finding], str(tmp_path))
        assert len(verified) == 1
        assert verified[0].status is FindingStatus.POTENTIAL
        assert verified[0].verification_note == note


def test_verifier_preserves_one_output_per_input(tmp_path: Path) -> None:
    findings = [_finding("missing-a.py"), _finding("missing-b.py", 9)]
    results = verify_findings(findings, str(tmp_path))
    assert len(results) == len(findings)
