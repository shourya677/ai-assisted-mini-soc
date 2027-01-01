from __future__ import annotations

from uuid import uuid4

from backend.database.connection import connection_scope


class ProcessingRunAlreadyActiveError(RuntimeError):
    """Raised when the same file is already being processed."""


def create_processing_run(
    file_hash: str,
    filename: str,
    db_path=None,
) -> str:
    """
    Create a new processing run.

    Completed uploads of the same file are allowed.
    Only a concurrent active run for the same file hash is rejected.
    """

    if not isinstance(file_hash, str) or not file_hash.strip():
        raise ValueError("file_hash must be a non-empty string")

    if not isinstance(filename, str) or not filename.strip():
        raise ValueError("filename must be a non-empty string")

    run_id = str(uuid4())

    with connection_scope(db_path) as connection:
        # Serialize run creation to avoid concurrent same-file claims.
        connection.execute("BEGIN IMMEDIATE")

        active_run = connection.execute(
            """
            SELECT id
            FROM ml_processing_runs
            WHERE file_hash = ?
              AND status = 'PROCESSING'
            LIMIT 1
            """,
            (file_hash,),
        ).fetchone()

        if active_run is not None:
            raise ProcessingRunAlreadyActiveError(
                "This file is already being processed."
            )

        connection.execute(
            """
            INSERT INTO ml_processing_runs (
                id,
                file_hash,
                filename,
                status
            )
            VALUES (?, ?, ?, 'PROCESSING')
            """,
            (run_id, file_hash, filename),
        )

    return run_id


def finalize_processing_run(
    run_id: str,
    summary: dict,
    db_path=None,
) -> None:
    """
    Complete a successful run.

    In one transaction:
    - Remove alerts from earlier completed runs of the same file.
    - Mark those earlier runs as REPLACED.
    - Mark the current run as COMPLETED.
    - Store its processing summary.
    """

    if not isinstance(run_id, str) or not run_id.strip():
        raise ValueError("run_id must be a non-empty string")

    if not isinstance(summary, dict):
        raise TypeError("summary must be a dictionary")

    fields = {
        "records_processed": summary.get("records_processed", 0),
        "valid_records": summary.get("valid_records", 0),
        "total_windows": summary.get("total_windows", 0),
        "anomaly_count": summary.get("anomaly_count", 0),
        "alerts_saved": summary.get("alerts_saved", 0),
    }

    for name, value in fields.items():
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")

    with connection_scope(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")

        current_run = connection.execute(
            """
            SELECT file_hash, status
            FROM ml_processing_runs
            WHERE id = ?
            """,
            (run_id,),
        ).fetchone()

        if current_run is None:
            raise ValueError("Processing run does not exist")

        if current_run["status"] != "PROCESSING":
            raise ValueError("Processing run is not active")

        file_hash = current_run["file_hash"]

        # Remove only alerts from previous successful runs of this exact file.
        connection.execute(
            """
            DELETE FROM ml_alerts
            WHERE processing_run_id IN (
                SELECT id
                FROM ml_processing_runs
                WHERE file_hash = ?
                  AND id != ?
                  AND status = 'COMPLETED'
            )
            """,
            (file_hash, run_id),
        )

        connection.execute(
            """
            UPDATE ml_processing_runs
            SET status = 'REPLACED'
            WHERE file_hash = ?
              AND id != ?
              AND status = 'COMPLETED'
            """,
            (file_hash, run_id),
        )

        connection.execute(
            """
            UPDATE ml_processing_runs
            SET
                status = 'COMPLETED',
                records_processed = ?,
                valid_records = ?,
                total_windows = ?,
                anomaly_count = ?,
                alerts_saved = ?,
                completed_at = CURRENT_TIMESTAMP
            WHERE id = ?
            """,
            (
                fields["records_processed"],
                fields["valid_records"],
                fields["total_windows"],
                fields["anomaly_count"],
                fields["alerts_saved"],
                run_id,
            ),
        )


def fail_processing_run(
    run_id: str,
    db_path=None,
) -> None:
    """
    Mark a run as failed and remove only its partial alerts.

    Previous successful runs are deliberately preserved.
    """

    if not isinstance(run_id, str) or not run_id.strip():
        raise ValueError("run_id must be a non-empty string")

    with connection_scope(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")

        current_run = connection.execute(
            """
            SELECT status
            FROM ml_processing_runs
            WHERE id = ?
            """,
            (run_id,),
        ).fetchone()

        if current_run is None:
            return

        if current_run["status"] != "PROCESSING":
            return

        connection.execute(
            """
            DELETE FROM ml_alerts
            WHERE processing_run_id = ?
            """,
            (run_id,),
        )

        connection.execute(
            """
            UPDATE ml_processing_runs
            SET status = 'FAILED'
            WHERE id = ?
            """,
            (run_id,),
        )
