"""Append-only SQLite storage for validated audit events."""

from __future__ import annotations

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing, contextmanager
from datetime import UTC, datetime

from app.schemas import AuditEvent, AuditEventType


class AuditStoreError(Exception):
    """Raised when the SQLite audit store cannot complete an operation."""


class AuditStore:
    """Persist validated audit events in a local append-only SQLite database."""

    def __init__(self, db_path: str | os.PathLike[str]) -> None:
        self._db_path = os.fspath(db_path)
        with self._connection() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    run_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    type TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY (run_id, seq)
                )
                """
            )
            connection.execute(
                """
                CREATE TRIGGER IF NOT EXISTS events_no_update
                BEFORE UPDATE ON events
                BEGIN
                    SELECT RAISE(ABORT, 'events are append-only');
                END
                """
            )
            connection.execute(
                """
                CREATE TRIGGER IF NOT EXISTS events_no_delete
                BEFORE DELETE ON events
                BEGIN
                    SELECT RAISE(ABORT, 'events are append-only');
                END
                """
            )

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        try:
            connection = sqlite3.connect(self._db_path, isolation_level=None)
            with closing(connection):
                connection.execute("PRAGMA busy_timeout=5000")
                connection.execute("PRAGMA journal_mode=WAL")
                connection.execute("PRAGMA synchronous=FULL")
                yield connection
        except sqlite3.Error as exc:
            raise AuditStoreError("SQLite audit store operation failed.") from exc

    def record_event(
        self,
        run_id: str,
        event_type: AuditEventType,
        payload: dict | None = None,
    ) -> AuditEvent:
        """Validate then atomically assign a per-run sequence and append an event."""
        initial = AuditEvent(
            run_id=run_id,
            seq=0,
            type=event_type,
            timestamp=datetime.now(UTC),
            payload={} if payload is None else payload,
        )
        payload_json = json.dumps(
            initial.payload,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )

        with self._connection() as connection:
            try:
                connection.execute("BEGIN IMMEDIATE")
                row = connection.execute(
                    "SELECT COALESCE(MAX(seq) + 1, 0) FROM events WHERE run_id = ?",
                    (initial.run_id,),
                ).fetchone()
                seq = row[0]
                event = AuditEvent(
                    run_id=initial.run_id,
                    seq=seq,
                    type=initial.type,
                    timestamp=initial.timestamp,
                    payload=initial.payload,
                )
                connection.execute(
                    """
                    INSERT INTO events (run_id, seq, type, timestamp, payload_json)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        event.run_id,
                        event.seq,
                        event.type.value,
                        event.timestamp.isoformat(),
                        payload_json,
                    ),
                )
                connection.execute("COMMIT")
                return event
            except sqlite3.Error:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise
            except Exception:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise

    def list_events(self, run_id: str) -> list[AuditEvent]:
        """Return a run's events in sequence order, validating every stored row."""
        AuditEvent(
            run_id=run_id,
            seq=0,
            type=AuditEventType.RUN_CREATED,
            timestamp=datetime.now(UTC),
            payload={},
        )
        events: list[AuditEvent] = []
        with self._connection() as connection:
            rows = connection.execute(
                """
                SELECT run_id, seq, type, timestamp, payload_json
                FROM events
                WHERE run_id = ?
                ORDER BY seq
                """,
                (run_id,),
            ).fetchall()
        for stored_run_id, seq, event_type, timestamp, payload_json in rows:
            events.append(
                AuditEvent(
                    run_id=stored_run_id,
                    seq=seq,
                    type=event_type,
                    timestamp=datetime.fromisoformat(timestamp).astimezone(UTC),
                    payload=json.loads(payload_json),
                )
            )
        return events

    def list_run_ids(self) -> list[str]:
        """Return all run identifiers in lexical order."""
        with self._connection() as connection:
            rows = connection.execute(
                "SELECT DISTINCT run_id FROM events ORDER BY run_id"
            ).fetchall()
        return [row[0] for row in rows]
