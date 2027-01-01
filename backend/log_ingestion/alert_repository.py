from pathlib import Path
import sqlite3

from backend.database.connection import connection_scope
from backend.log_ingestion.detector import SecurityAlert


ALLOWED_STATUSES = {
    "OPEN",
    "ACKNOWLEDGED",
    "RESOLVED",
}

ALLOWED_TRANSITIONS = {
    "OPEN": {"OPEN", "ACKNOWLEDGED", "RESOLVED"},
    "ACKNOWLEDGED": {"ACKNOWLEDGED", "RESOLVED"},
    "RESOLVED": {"RESOLVED"},
}


def insert_alert(
    connection: sqlite3.Connection,
    alert: SecurityAlert,
) -> int:
    """Insert one alert using an existing database connection."""

    cursor = connection.execute(
        """
        INSERT INTO alerts (
            rule,
            source_ip,
            attempts,
            severity,
            message
        )
        VALUES (?, ?, ?, ?, ?)
        """,
        (
            alert.rule,
            alert.source_ip,
            alert.attempts,
            alert.severity,
            alert.message,
        ),
    )

    return int(cursor.lastrowid)


def save_alerts(
    alerts: list[SecurityAlert],
    db_path: str | Path | None = None,
) -> list[int]:
    """Save alerts to SQLite and return their database IDs."""

    alert_ids = []

    with connection_scope(db_path) as connection:
        for alert in alerts:
            alert_id = insert_alert(connection, alert)
            alert_ids.append(alert_id)

    return alert_ids


def get_alert(
    alert_id: int,
    db_path: str | Path | None = None,
) -> dict | None:
    """Retrieve one alert with its current status."""

    with connection_scope(db_path) as connection:
        row = connection.execute(
            """
            SELECT
                a.id,
                a.rule,
                a.source_ip,
                a.attempts,
                a.severity,
                a.message,
                a.created_at,
                COALESCE(s.status, 'OPEN') AS status
            FROM alerts AS a
            LEFT JOIN alert_statuses AS s
                ON a.id = s.alert_id
            WHERE a.id = ?
            """,
            (alert_id,),
        ).fetchone()

        return dict(row) if row else None


def list_alerts(
    severity: str | None = None,
    source_ip: str | None = None,
    status: str | None = None,
    limit: int = 100,
    offset: int = 0,
    db_path: str | Path | None = None,
) -> list[dict]:
    """Retrieve alerts with optional filters and pagination."""

    if limit < 1 or limit > 500:
        raise ValueError("Limit must be between 1 and 500.")

    if offset < 0:
        raise ValueError("Offset cannot be negative.")

    query = """
        SELECT
            a.id,
            a.rule,
            a.source_ip,
            a.attempts,
            a.severity,
            a.message,
            a.created_at,
            COALESCE(s.status, 'OPEN') AS status
        FROM alerts AS a
        LEFT JOIN alert_statuses AS s
            ON a.id = s.alert_id
        WHERE 1 = 1
    """

    parameters = []

    if severity:
        query += " AND UPPER(a.severity) = ?"
        parameters.append(severity.upper())

    if source_ip:
        query += " AND a.source_ip = ?"
        parameters.append(source_ip)

    if status:
        normalized_status = status.upper()

        if normalized_status not in ALLOWED_STATUSES:
            raise ValueError(
                f"Invalid alert status: {normalized_status}"
            )

        query += " AND COALESCE(s.status, 'OPEN') = ?"
        parameters.append(normalized_status)

    query += " ORDER BY a.id DESC LIMIT ? OFFSET ?"
    parameters.extend([limit, offset])

    with connection_scope(db_path) as connection:
        rows = connection.execute(
            query,
            parameters,
        ).fetchall()

        return [dict(row) for row in rows]


def update_alert_status(
    alert_id: int,
    new_status: str,
    db_path: str | Path | None = None,
) -> dict:
    """Validate and persist an alert status transition."""

    normalized_status = new_status.upper()

    if normalized_status not in ALLOWED_STATUSES:
        raise ValueError(
            f"Invalid alert status: {normalized_status}"
        )

    with connection_scope(db_path) as connection:
        alert = connection.execute(
            "SELECT id FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()

        if alert is None:
            raise LookupError(
                f"Alert with ID {alert_id} not found."
            )

        status_row = connection.execute(
            """
            SELECT status
            FROM alert_statuses
            WHERE alert_id = ?
            """,
            (alert_id,),
        ).fetchone()

        current_status = (
            status_row["status"] if status_row else "OPEN"
        )

        if normalized_status not in ALLOWED_TRANSITIONS[current_status]:
            raise ValueError(
                f"Invalid status transition: "
                f"{current_status} -> {normalized_status}"
            )

        connection.execute(
            """
            INSERT INTO alert_statuses (
                alert_id,
                status,
                updated_at
            )
            VALUES (?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(alert_id)
            DO UPDATE SET
                status = excluded.status,
                updated_at = CURRENT_TIMESTAMP
            """,
            (alert_id, normalized_status),
        )

    updated_alert = get_alert(alert_id, db_path)

    if updated_alert is None:
        raise LookupError(
            f"Alert with ID {alert_id} could not be retrieved."
        )

    return updated_alert


def get_alert_stats(
    db_path: str | Path | None = None,
) -> dict:
    """Calculate alert statistics directly from SQLite."""

    with connection_scope(db_path) as connection:
        row = connection.execute(
            """
            SELECT
                COUNT(*) AS total,

                SUM(
                    CASE WHEN COALESCE(s.status, 'OPEN') = 'OPEN'
                    THEN 1 ELSE 0 END
                ) AS open,

                SUM(
                    CASE WHEN COALESCE(s.status, 'OPEN') = 'ACKNOWLEDGED'
                    THEN 1 ELSE 0 END
                ) AS acknowledged,

                SUM(
                    CASE WHEN COALESCE(s.status, 'OPEN') = 'RESOLVED'
                    THEN 1 ELSE 0 END
                ) AS resolved,

                SUM(
                    CASE WHEN UPPER(a.severity) = 'HIGH'
                    THEN 1 ELSE 0 END
                ) AS high,

                SUM(
                    CASE WHEN UPPER(a.severity) = 'MEDIUM'
                    THEN 1 ELSE 0 END
                ) AS medium,

                SUM(
                    CASE WHEN UPPER(a.severity) = 'LOW'
                    THEN 1 ELSE 0 END
                ) AS low

            FROM alerts AS a
            LEFT JOIN alert_statuses AS s
                ON a.id = s.alert_id
            """
        ).fetchone()

        return {
            key: row[key] or 0
            for key in (
                "total",
                "open",
                "acknowledged",
                "resolved",
                "high",
                "medium",
                "low",
            )
        }
