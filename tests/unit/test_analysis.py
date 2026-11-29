from __future__ import annotations

import json
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from app.analysis import RuffBanditAnalyzer, analyze
from app.analysis.ruff_runner import _bandit_findings, _ruff_findings
from app.schemas import FindingStatus


def test_real_tools_return_redacted_findings_and_runs(tmp_path: Path) -> None:
    (tmp_path / "probe.py").write_text(
        "import unused_probe\npassword = 'SENTINEL_M2F2_PASSWORD'\nimport subprocess\nsubprocess.run(['echo', 'ok'], shell=True)\n",
        encoding="utf-8",
    )
    result = analyze(str(tmp_path))
    assert {run.tool for run in result.tool_runs} == {"ruff", "bandit"}
    assert all(run.error is None for run in result.tool_runs)
    assert any(f.rule_id == "F401" and f.tool == "ruff" for f in result.findings)
    assert any(f.rule_id == "B105" and f.tool == "bandit" for f in result.findings)
    assert all(f.status is FindingStatus.UNVERIFIED for f in result.findings)
    assert all("SENTINEL_M2F2_PASSWORD" not in f.evidence for f in result.findings)
    assert isinstance(RuffBanditAnalyzer().analyze(None, str(tmp_path)).findings, list)


def test_ruff_parser_rejects_bad_json_and_omits_fix_edits(tmp_path: Path) -> None:
    import pytest
    with pytest.raises(json.JSONDecodeError):
        _ruff_findings(tmp_path, "{")
    data = [{"filename": str(tmp_path / "a.py"), "code": "F401", "message": "bad", "location": {"row": 1, "column": 1},
             "fix": {"applicability": "safe", "edits": [{"content": "SENTINEL"}]}}]
    finding = _ruff_findings(tmp_path, json.dumps(data))[0][0]
    assert "SENTINEL" not in finding.evidence
    assert "edits" not in finding.evidence


def test_bandit_parser_whitelists_source_snippet(tmp_path: Path) -> None:
    data = {"results": [{"filename": str(tmp_path / "a.py"), "line_number": 1, "col_offset": 0,
                         "test_id": "B105", "issue_severity": "HIGH", "issue_confidence": "HIGH",
                         "issue_text": "password issue", "code": "SENTINEL_SOURCE", "more_info": "url"}]}
    finding = _bandit_findings(tmp_path, json.dumps(data))[0][0]
    assert "SENTINEL_SOURCE" not in finding.evidence
    assert "code" not in finding.evidence


def test_real_bandit_password_is_redacted_from_every_result_field(tmp_path: Path) -> None:
    sentinel = "sentinel-secret-xyz"
    (tmp_path / "probe.py").write_text(
        f'PASSWORD = "{sentinel}"\nimport subprocess\nsubprocess.run(["echo", "ok"], shell=True)\n',
        encoding="utf-8",
    )
    result = analyze(str(tmp_path))
    assert {finding.rule_id for finding in result.findings if finding.tool == "bandit"} >= {"B105", "B602"}
    for finding in result.findings:
        assert sentinel not in " ".join(str(value) for value in finding.model_dump().values())
    for run in result.tool_runs:
        assert sentinel not in " ".join(str(value) for value in run.model_dump().values())


def test_analyze_runs_concurrently_with_isolated_bandit_config(tmp_path: Path) -> None:
    repos = [tmp_path / "repo-a", tmp_path / "repo-b"]
    for repo in repos:
        repo.mkdir()
        (repo / "sample.py").write_text("import os\n", encoding="utf-8")
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda repo: analyze(str(repo)), repos))
    assert all(len(result.tool_runs) == 2 for result in results)
    assert all(run.error is None for result in results for run in result.tool_runs)


def test_fixed_shared_bandit_config_is_not_created() -> None:
    assert not (Path(tempfile.gettempdir()) / "jarvis-m2f2-empty-bandit.ini").exists()
