"""Persistent, minimal-data security audit logging."""

from enum import StrEnum
from pathlib import Path
import logging
import sqlite3
import time

from backend.database.connection import connection_scope


LOGGER = logging.getLogger(__name__)


class AuditEvent(StrEnum):
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    LOGOUT_SUCCESS = "LOGOUT_SUCCESS"
    AUTHENTICATION_DENIED = "AUTHENTICATION_DENIED"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    CSRF_REJECTED = "CSRF_REJECTED"
    RATE_LIMIT_EXCEEDED = "RATE_LIMIT_EXCEEDED"
    ALERT_ACKNOWLEDGED = "ALERT_ACKNOWLEDGED"
    ALERT_RESOLVED = "ALERT_RESOLVED"
    INCIDENT_MODIFIED = "INCIDENT_MODIFIED"
    LOG_UPLOADED = "LOG_UPLOADED"
    ML_ALERT_ASSESSED = "ML_ALERT_ASSESSED"
    ML_ANALYSIS_COMPLETED = "ML_ANALYSIS_COMPLETED"
    LOG_ANALYSIS_COMPLETED = "LOG_ANALYSIS_COMPLETED"
    SECURITY_FAILURE = "SECURITY_FAILURE"


WARNING_EVENTS = frozenset({
    AuditEvent.LOGIN_FAILURE,
    AuditEvent.AUTHENTICATION_DENIED,
    AuditEvent.PERMISSION_DENIED,
    AuditEvent.CSRF_REJECTED,
    AuditEvent.RATE_LIMIT_EXCEEDED,
})


def event_severity(event: AuditEvent) -> str:
    if event == AuditEvent.SECURITY_FAILURE:
        return "ERROR"

    if event in WARNING_EVENTS:
        return "WARNING"

    return "INFO"


def initialize_audit_schema(
    db_path: str | Path,
) -> None:
    """Create additive audit storage in an explicit database."""

    database = Path(db_path).resolve()

    if not database.is_file():
        raise ValueError("Audit database must already exist.")

    with connection_scope(database) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_at INTEGER NOT NULL
                    CHECK (occurred_at >= 0),
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL
                    CHECK (severity IN ('INFO', 'WARNING', 'ERROR')),
                actor_user_id INTEGER
                    CHECK (actor_user_id IS NULL OR actor_user_id > 0),
                http_status INTEGER
                    CHECK (
                        http_status IS NULL
                        OR http_status BETWEEN 100 AND 599
                    )
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_audit_time
            ON security_audit_events(occurred_at, id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_audit_event
            ON security_audit_events(event_type, occurred_at)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_security_audit_actor
            ON security_audit_events(actor_user_id, occurred_at)
        """)

        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(security_audit_events)"
            )
        }

        required = {
            "id",
            "occurred_at",
            "event_type",
            "severity",
            "actor_user_id",
            "http_status",
        }

        if not required.issubset(columns):
            raise RuntimeError("Invalid audit database schema.")


def record_audit_event(
    event: AuditEvent,
    *,
    db_path: str | Path,
    actor_user_id: int | None = None,
    http_status: int | None = None,
) -> int:
    """Record a strictly typed event without arbitrary request data."""

    if not isinstance(event, AuditEvent):
        raise ValueError("Invalid audit event.")

    if actor_user_id is not None:
        if type(actor_user_id) is not int or actor_user_id <= 0:
            raise ValueError("Invalid audit actor.")

    if http_status is not None:
        if type(http_status) is not int:
            raise ValueError("Invalid HTTP status.")

        if not 100 <= http_status <= 599:
            raise ValueError("Invalid HTTP status.")

    database = Path(db_path).resolve()

    if not database.is_file():
        raise ValueError("Audit database does not exist.")

    with connection_scope(database) as connection:
        cursor = connection.execute(
            """
            INSERT INTO security_audit_events (
                occurred_at,
                event_type,
                severity,
                actor_user_id,
                http_status
            )
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                int(time.time()),
                event.value,
                event_severity(event),
                actor_user_id,
                http_status,
            ),
        )

        return int(cursor.lastrowid)


def try_record_audit_event(
    event: AuditEvent,
    *,
    db_path: str | Path,
    actor_user_id: int | None = None,
    http_status: int | None = None,
) -> bool:
    """Record safely without exposing internal failure details."""

    try:
        record_audit_event(
            event,
            db_path=db_path,
            actor_user_id=actor_user_id,
            http_status=http_status,
        )
        return True

    except (sqlite3.Error, ValueError, OSError, RuntimeError):
        LOGGER.error("Security audit persistence failed.")
        return False


def list_audit_events(
    *,
    db_path: str | Path,
    limit: int = 100,
    offset: int = 0,
    event: AuditEvent | None = None,
) -> list[dict]:
    """Internal bounded audit retrieval."""

    if type(limit) is not int or not 1 <= limit <= 500:
        raise ValueError("Invalid audit query limit.")

    if type(offset) is not int or not 0 <= offset <= 100000:
        raise ValueError("Invalid audit query offset.")

    if event is not None and not isinstance(event, AuditEvent):
        raise ValueError("Invalid audit event filter.")

    database = Path(db_path).resolve()

    if not database.is_file():
        raise ValueError("Audit database does not exist.")

    query = """
        SELECT id, occurred_at, event_type, severity,
               actor_user_id, http_status
        FROM security_audit_events
    """

    parameters = []

    if event is not None:
        query += " WHERE event_type = ?"
        parameters.append(event.value)

    query += " ORDER BY id DESC LIMIT ? OFFSET ?"
    parameters.extend((limit, offset))

    with connection_scope(database) as connection:
        rows = connection.execute(query, parameters).fetchall()

        return [dict(row) for row in rows]