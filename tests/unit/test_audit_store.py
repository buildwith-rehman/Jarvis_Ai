"""Tests for the append-only SQLite audit event store."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from app.audit.store import AuditStore, AuditStoreError
from app.schemas import AuditEvent, AuditEventType


def test_events_round_trip_in_insertion_order(tmp_path) -> None:
    store = AuditStore(tmp_path / "audit.db")
    recorded = [
        store.record_event("run-one", AuditEventType.RUN_CREATED, {"item": index})
        for index in range(3)
    ]

    loaded = store.list_events("run-one")

    assert [event.seq for event in loaded] == [0, 1, 2]
    assert loaded == recorded


def test_sequence_is_independent_per_run_id(tmp_path) -> None:
    store = AuditStore(tmp_path / "audit.db")

    assert store.record_event("run-a", AuditEventType.RUN_CREATED).seq == 0
    assert store.record_event("run-b", AuditEventType.RUN_CREATED).seq == 0
    assert store.record_event("run-a", AuditEventType.RUN_STARTED).seq == 1
    assert store.list_run_ids() == ["run-a", "run-b"]


def test_concurrent_events_have_contiguous_unique_sequences(tmp_path) -> None:
    store = AuditStore(tmp_path / "audit.db")

    def record(index: int) -> AuditEvent:
        return store.record_event("concurrent-run", AuditEventType.OBSERVATION_RECORDED, {"index": index})

    with ThreadPoolExecutor(max_workers=8) as executor:
        events = list(executor.map(record, range(200)))

    loaded = store.list_events("concurrent-run")
    sequences = [event.seq for event in loaded]
    assert len(events) == len(loaded) == 200
    assert sequences == list(range(200))
    assert len(set(sequences)) == 200


def test_events_persist_when_store_is_reopened(tmp_path) -> None:
    path = tmp_path / "audit.db"
    original = AuditStore(path).record_event("persistent-run", AuditEventType.RUN_CREATED, {"ok": True})

    reopened = AuditStore(path)

    assert reopened.list_events("persistent-run") == [original]


def test_file_database_uses_wal_journal_mode(tmp_path) -> None:
    path = tmp_path / "audit.db"
    AuditStore(path)

    with closing(sqlite3.connect(path)) as connection:
        journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]

    assert journal_mode.casefold() == "wal"


def test_connections_use_full_synchronous_mode(tmp_path) -> None:
    path = tmp_path / "audit.db"
    AuditStore(path)
    with closing(sqlite3.connect(path)) as connection:
        assert connection.execute("PRAGMA synchronous").fetchone()[0] == 2


@pytest.mark.parametrize(
    "payload",
    [{"password": "not-stored"}, {"message": "first line\nsecond line"}],
)
def test_invalid_payload_writes_nothing(tmp_path, payload: dict) -> None:
    store = AuditStore(tmp_path / "audit.db")

    with pytest.raises(ValidationError):
        store.record_event("safe-run", AuditEventType.RUN_CREATED, payload)

    assert store.list_events("safe-run") == []


def test_sql_injection_run_id_is_rejected_and_table_remains_intact(tmp_path) -> None:
    path = tmp_path / "audit.db"
    store = AuditStore(path)

    with pytest.raises(ValidationError):
        store.record_event("x'; DROP TABLE events;--", AuditEventType.RUN_CREATED)

    assert store.record_event("safe-run", AuditEventType.RUN_CREATED).seq == 0
    assert store.list_run_ids() == ["safe-run"]


def test_sql_injection_text_is_stored_as_literal_payload(tmp_path) -> None:
    value = "'; DROP TABLE events;--"
    store = AuditStore(tmp_path / "audit.db")

    recorded = store.record_event("safe-run", AuditEventType.RUN_CREATED, {"note": value})

    assert recorded.payload["note"] == value
    assert store.list_events("safe-run") == [recorded]


def test_update_and_delete_are_rejected_by_triggers(tmp_path) -> None:
    path = tmp_path / "audit.db"
    store = AuditStore(path)
    store.record_event("protected-run", AuditEventType.RUN_CREATED)

    with closing(sqlite3.connect(path)) as connection:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute("UPDATE events SET type = ? WHERE run_id = ?", ("RUN_FAILED", "protected-run"))
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            connection.execute("DELETE FROM events WHERE run_id = ?", ("protected-run",))


def test_invalid_database_path_raises_audit_store_error(tmp_path) -> None:
    invalid_path = tmp_path / "missing-parent" / "audit.db"

    with pytest.raises(AuditStoreError) as raised:
        AuditStore(invalid_path)

    assert isinstance(raised.value.__cause__, sqlite3.Error)


def test_unknown_event_type_is_rejected(tmp_path) -> None:
    store = AuditStore(tmp_path / "audit.db")

    with pytest.raises(ValidationError):
        store.record_event("safe-run", "NOT_A_REAL_EVENT")


def test_recorded_timestamp_is_utc_aware(tmp_path) -> None:
    store = AuditStore(tmp_path / "audit.db")

    event = store.record_event("time-run", AuditEventType.RUN_CREATED)

    assert event.timestamp.tzinfo is not None
    assert event.timestamp.utcoffset() == datetime.now(UTC).utcoffset()
    assert store.list_events("time-run")[0].timestamp.tzinfo is not None
