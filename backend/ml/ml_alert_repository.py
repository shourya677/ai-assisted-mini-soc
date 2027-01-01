
import sqlite3

from backend.database.connection import connection_scope
from backend.ml.alert_generator import MLAnomalyAlert


def insert_ml_alert(
    connection: sqlite3.Connection,
    alert: MLAnomalyAlert,
    processing_run_id: str | None = None,
) -> int:
    """
    Insert one ML anomaly alert into the database.
    Optionally associate it with a processing run.
    Returns the newly created alert ID.
    """

    if not isinstance(alert, MLAnomalyAlert):
        raise TypeError("alert must be an MLAnomalyAlert instance")

    if processing_run_id is not None and (
        not isinstance(processing_run_id, str) or not processing_run_id.strip()
    ):
        raise ValueError("processing_run_id must be a non-empty string or None")

    cursor = connection.execute(
        """
        INSERT INTO ml_alerts (
            source_user,
            source_computer,
            window_start,
            anomaly_score,
            severity,
            message,
            processing_run_id
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            alert.source_user,
            alert.source_computer,
            alert.window_start,
            alert.anomaly_score,
            alert.severity,
            alert.message,
            processing_run_id,
        ),
    )

    return int(cursor.lastrowid)


def save_ml_alerts(
    alerts: list[MLAnomalyAlert],
    db_path=None,
    processing_run_id: str | None = None,
) -> list[int]:
    """
    Save multiple ML anomaly alerts in one transaction.
    Optionally associate all alerts with a processing run.
    Returns the inserted database IDs.
    """

    if not isinstance(alerts, list):
        raise TypeError("alerts must be a list")

    if processing_run_id is not None and (
        not isinstance(processing_run_id, str) or not processing_run_id.strip()
    ):
        raise ValueError("processing_run_id must be a non-empty string or None")

    if not alerts:
        return []

    if not all(isinstance(alert, MLAnomalyAlert) for alert in alerts):
        raise TypeError(
            "Every item must be an MLAnomalyAlert instance"
        )

    alert_ids = []

    with connection_scope(db_path) as connection:
        for alert in alerts:
            alert_id = insert_ml_alert(
                connection,
                alert,
                processing_run_id=processing_run_id,
            )
            alert_ids.append(alert_id)

    return alert_ids


def list_ml_alerts(
    limit: int = 100,
    offset: int = 0,
    source_user: str | None = None,
    source_computer: str | None = None,
    db_path=None,
) -> list[dict]:
    """Retrieve ML alerts with optional user/computer filters."""

    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("limit must be a positive integer")

    if not isinstance(offset, int) or isinstance(offset, bool) or offset < 0:
        raise ValueError("offset must be a non-negative integer")

    query = "SELECT * FROM ml_alerts WHERE 1=1"
    parameters = []

    if source_user is not None:
        query += " AND source_user = ?"
        parameters.append(source_user)

    if source_computer is not None:
        query += " AND source_computer = ?"
        parameters.append(source_computer)

    query += " ORDER BY id DESC LIMIT ? OFFSET ?"
    parameters.extend([limit, offset])

    with connection_scope(db_path) as connection:
        rows = connection.execute(
            query,
            parameters,
        ).fetchall()

    return [dict(row) for row in rows]


def get_ml_alert(
    alert_id: int,
    db_path=None,
) -> dict | None:
    """Retrieve one ML alert using its database ID."""

    if not isinstance(alert_id, int) or isinstance(alert_id, bool) or alert_id < 1:
        raise ValueError("alert_id must be a positive integer")

    with connection_scope(db_path) as connection:
        row = connection.execute(
            "SELECT * FROM ml_alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()

    return dict(row) if row is not None else None


def get_ml_alert_stats(db_path=None) -> dict:
    """Return summary statistics for persisted ML alerts."""

    with connection_scope(db_path) as connection:
        row = connection.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN severity = 'UNASSESSED' THEN 1 ELSE 0 END)
                    AS unassessed
            FROM ml_alerts
            """
        ).fetchone()

    return {
        "total": row["total"],
        "unassessed": row["unassessed"] or 0,
    }
