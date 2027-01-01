
import logging
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from backend.log_ingestion.parser import SecurityEvent


def timestamp_key(value: datetime) -> int:
    """Convert a datetime into an exact integer microsecond key."""

    if value.tzinfo is not None and value.utcoffset() is not None:
        value = value.astimezone(timezone.utc).replace(tzinfo=None)

    return (
        (value.toordinal() - 1) * 86_400_000_000
        + (
            value.hour * 3600
            + value.minute * 60
            + value.second
        ) * 1_000_000
        + value.microsecond
    )


class StreamingEventStore:
    """Temporary SQLite-backed storage for security events."""

    def __init__(self, directory=None):
        self._temporary_file = tempfile.NamedTemporaryFile(
            prefix="soc_events_",
            suffix=".sqlite3",
            dir=directory,
            delete=False,
        )
        self.path = Path(self._temporary_file.name)
        self._temporary_file.close()

        self._connection = None
        try:
            self._connection = sqlite3.connect(self.path)
            self._closed = False

            self._connection.execute("""
                CREATE TABLE events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    timestamp_key INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    username TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    destination_port INTEGER,
                    protocol TEXT NOT NULL
                )
            """)

            self._connection.execute("""
                CREATE INDEX idx_event_time
                ON events(timestamp_key, event_id)
            """)

            self._connection.execute("""
                CREATE INDEX idx_event_account
                ON events(event_type, source_ip, username, timestamp_key)
            """)

            self._connection.commit()
        except BaseException:
            try:
                if self._connection is not None:
                    self._connection.close()
            finally:
                try:
                    self.path.unlink(missing_ok=True)
                except OSError:
                    logging.getLogger(__name__).warning("Temporary event store cleanup failed.")
            raise

    def append(self, event: SecurityEvent) -> None:
        if self._closed:
            raise RuntimeError("Event store is closed.")

        if not isinstance(event, SecurityEvent):
            raise TypeError("Expected a SecurityEvent instance.")

        self._connection.execute(
            """
            INSERT INTO events (
                timestamp, timestamp_key, event_type, username,
                source_ip, destination_ip, destination_port, protocol
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event.timestamp.isoformat(),
                timestamp_key(event.timestamp),
                event.event_type,
                event.username,
                event.source_ip,
                event.destination_ip,
                event.destination_port,
                event.protocol,
            ),
        )

    def commit(self):
        if self._closed:
            raise RuntimeError("Event store is closed.")
        self._connection.commit()

    def _event_from_row(self, row) -> SecurityEvent:
        return SecurityEvent(
            timestamp=datetime.fromisoformat(row[0]),
            event_type=row[1],
            username=row[2],
            source_ip=row[3],
            destination_ip=row[4],
            destination_port=row[5],
            protocol=row[6],
        )

    def iter_events(self, batch_size: int = 1000) -> Iterator[SecurityEvent]:
        """Read events chronologically in bounded fetch batches."""

        if self._closed:
            raise RuntimeError("Event store is closed.")

        if not isinstance(batch_size, int) or batch_size <= 0:
            raise ValueError("batch_size must be a positive integer.")

        self.commit()

        cursor = self._connection.execute("""
            SELECT timestamp, event_type, username, source_ip,
                   destination_ip, destination_port, protocol
            FROM events
            ORDER BY timestamp_key, event_id
        """)

        while True:
            rows = cursor.fetchmany(batch_size)
            if not rows:
                break

            for row in rows:
                yield self._event_from_row(row)

    def iter_events_in_input_order(
        self,
        batch_size: int = 1000,
    ) -> Iterator[tuple[int, SecurityEvent]]:
        """Read events in their original upload order."""

        if self._closed:
            raise RuntimeError("Event store is closed.")

        if not isinstance(batch_size, int) or batch_size <= 0:
            raise ValueError("batch_size must be a positive integer.")

        self.commit()

        cursor = self._connection.execute("""
            SELECT event_id, timestamp, event_type, username,
                   source_ip, destination_ip, destination_port, protocol
            FROM events
            ORDER BY event_id
        """)

        while True:
            rows = cursor.fetchmany(batch_size)
            if not rows:
                break

            for row in rows:
                yield row[0], self._event_from_row(row[1:])

    def count_recent_failures(
        self,
        source_ip: str,
        username: str,
        start_key: int,
        end_key: int,
    ) -> int:
        """Count failures in an inclusive timestamp range."""

        if self._closed:
            raise RuntimeError("Event store is closed.")

        row = self._connection.execute(
            """
            SELECT COUNT(*)
            FROM events
            WHERE event_type = 'LOGIN_FAILED'
              AND source_ip = ?
              AND username = ?
              AND timestamp_key BETWEEN ? AND ?
            """,
            (source_ip, username, start_key, end_key),
        ).fetchone()

        return row[0]

    def count_recent_failures(
        self,
        source_ip: str,
        username: str,
        start_key: int,
        end_key: int,
    ) -> int:
        if self._closed:
            raise RuntimeError("Event store is closed.")

        row = self._connection.execute(
            """
            SELECT COUNT(*)
            FROM events
            WHERE UPPER(event_type) = 'LOGIN_FAILED'
              AND source_ip = ?
              AND username = ?
              AND timestamp_key BETWEEN ? AND ?
            """,
            (source_ip, username, start_key, end_key),
        ).fetchone()

        return row[0]

    def first_seen_source_ips(self):
        if self._closed:
            raise RuntimeError("Event store is closed.")

        self.commit()
        return [
            row[0]
            for row in self._connection.execute("""
                SELECT source_ip
                FROM events
                WHERE UPPER(event_type) = 'LOGIN_FAILED'
                GROUP BY source_ip
                ORDER BY MIN(event_id)
            """)
        ]

    def first_seen_network_pairs(self):
        if self._closed:
            raise RuntimeError("Event store is closed.")

        self.commit()
        return [
            (row[0], row[1])
            for row in self._connection.execute("""
                SELECT source_ip, destination_ip
                FROM events
                WHERE UPPER(event_type) = 'NETWORK_CONNECTION'
                  AND destination_ip != ''
                  AND destination_port IS NOT NULL
                GROUP BY source_ip, destination_ip
                ORDER BY MIN(event_id)
            """)
        ]

    def close(self):
        if self._closed:
            return

        self._connection.close()
        self._closed = True

        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            logging.getLogger(__name__).warning("Temporary event store cleanup failed.")

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()
        return False
