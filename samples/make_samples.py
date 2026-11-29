"""Generate small dashboard fixtures from the real shared schemas."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from app.schemas import AuditEvent, AuditEventType, RunReport, RunState, RunStatus


def main() -> None:
    destination = ROOT / "samples"
    destination.mkdir(exist_ok=True)
    now = datetime.now(UTC)
    status = RunStatus(run_id="sample-run", state=RunState.COMPLETED, updated_at=now)
    events = [
        AuditEvent(run_id="sample-run", seq=0, type=AuditEventType.RUN_CREATED, timestamp=now, payload={}),
        AuditEvent(
            run_id="sample-run",
            seq=1,
            type=AuditEventType.OBSERVATION_RECORDED,
            timestamp=now,
            payload={"from_state": "IDLE", "to_state": "INITIALIZING"},
        ),
        AuditEvent(run_id="sample-run", seq=2, type=AuditEventType.RUN_COMPLETED, timestamp=now, payload={}),
    ]
    report = RunReport(
        run_id="sample-run",
        repo_path="/example/repository",
        started_at=now,
        finished_at=now,
        final_state=RunState.COMPLETED,
        repository=None,
        confirmed_findings=[],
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
        limitations=["Sample report contains no repository scan data."],
        llm_calls=[],
    )
    for name, value in (("status", status), ("events", events), ("report", report)):
        payload = [item.model_dump(mode="json") for item in value] if isinstance(value, list) else value.model_dump(mode="json")
        (destination / f"{name}.json").write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"Wrote samples/{name}.json")


if __name__ == "__main__":
    main()
