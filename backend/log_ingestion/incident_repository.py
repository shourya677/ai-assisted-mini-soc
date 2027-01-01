import sqlite3
from pathlib import Path

from backend.database.connection import connection_scope
from backend.log_ingestion.detector import SecurityAlert
from backend.log_ingestion.incident_manager import (
    SecurityIncident,
    update_incident_status,
)


def load_incidents(
    db_path: str | Path | None = None,
) -> list[SecurityIncident]:
    """
    Load all incidents and their associated alerts from SQLite.
    """

    with connection_scope(db_path) as connection:
        incident_rows = connection.execute(
            """
            SELECT
                id,
                source_ip,
                severity,
                status,
                summary,
                recommended_action
            FROM incidents
            ORDER BY created_at, id
            """
        ).fetchall()

        incidents = []

        for row in incident_rows:
            alert_rows = connection.execute(
                """
                SELECT
                    a.rule,
                    a.source_ip,
                    a.attempts,
                    a.severity,
                    a.message
                FROM alerts AS a
                INNER JOIN incident_alerts AS ia
                    ON a.id = ia.alert_id
                WHERE ia.incident_id = ?
                ORDER BY a.id
                """,
                (row["id"],),
            ).fetchall()

            alerts = [
                SecurityAlert(
                    rule=alert["rule"],
                    source_ip=alert["source_ip"],
                    attempts=alert["attempts"],
                    severity=alert["severity"],
                    message=alert["message"],
                )
                for alert in alert_rows
            ]

            incidents.append(
                SecurityIncident(
                    incident_id=row["id"],
                    source_ip=row["source_ip"],
                    severity=row["severity"],
                    alerts=alerts,
                    status=row["status"],
                    summary=row["summary"],
                    recommended_action=row["recommended_action"],
                )
            )

        return incidents


def append_new_incidents(
    new_incidents: list[SecurityIncident],
    db_path: str | Path | None = None,
) -> list[SecurityIncident]:
    """
    Insert new incidents and their alerts into SQLite.

    Existing incident IDs are not inserted again.
    All inserts are performed in one transaction.
    """

    with connection_scope(db_path) as connection:

        for incident in new_incidents:

            existing = connection.execute(
                """
                SELECT 1
                FROM incidents
                WHERE id = ?
                """,
                (incident.incident_id,),
            ).fetchone()

            if existing is not None:
                continue

            connection.execute(
                """
                INSERT INTO incidents (
                    id,
                    source_ip,
                    severity,
                    status,
                    summary,
                    recommended_action
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    incident.incident_id,
                    incident.source_ip,
                    incident.severity,
                    incident.status,
                    incident.summary,
                    incident.recommended_action,
                ),
            )

            for alert in incident.alerts:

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

                alert_id = cursor.lastrowid

                connection.execute(
                    """
                    INSERT INTO incident_alerts (
                        incident_id,
                        alert_id
                    )
                    VALUES (?, ?)
                    """,
                    (
                        incident.incident_id,
                        alert_id,
                    ),
                )

    return load_incidents(db_path)


def update_incident_status_in_db(
    incident_id: str,
    new_status: str,
    db_path: str | Path | None = None,
) -> SecurityIncident:
    """
    Validate and persist an incident status update.
    """

    with connection_scope(db_path) as connection:

        row = connection.execute(
            """
            SELECT
                id,
                source_ip,
                severity,
                status,
                summary,
                recommended_action
            FROM incidents
            WHERE id = ?
            """,
            (incident_id,),
        ).fetchone()

        if row is None:
            raise LookupError(
                f"Incident '{incident_id}' not found."
            )

        incident = SecurityIncident(
            incident_id=row["id"],
            source_ip=row["source_ip"],
            severity=row["severity"],
            status=row["status"],
            summary=row["summary"],
            recommended_action=row["recommended_action"],
        )

        update_incident_status(incident, new_status)

        connection.execute(
            """
            UPDATE incidents
            SET status = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (
                incident.status,
                incident_id,
            ),
        )

    updated_incidents = load_incidents(db_path)

    for updated_incident in updated_incidents:
        if updated_incident.incident_id == incident_id:
            return updated_incident

    raise LookupError(
        f"Incident '{incident_id}' could not be retrieved after update."
    )
