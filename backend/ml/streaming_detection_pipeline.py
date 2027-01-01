import math
import sqlite3
import tempfile
from pathlib import Path

import pandas as pd

from backend.security.bounded_ml_csv import open_ml_csv_chunks

from backend.ml.preprocessing import preprocess_authentication_data
from backend.ml.alert_generator import generate_ml_alerts
from backend.ml.ml_alert_repository import save_ml_alerts


CHUNK_SIZE = 50_000
PREDICTION_BATCH_SIZE = 5_000
WINDOW_SECONDS = 300

REQUIRED_COLUMNS = [
    "time",
    "source_user",
    "destination_user",
    "source_computer",
    "destination_computer",
    "authentication_type",
    "logon_type",
    "orientation",
    "success",
]

FEATURE_COLUMNS = [
    "failure_ratio",
    "failed_attempts",
    "unique_destination_computers",
    "unique_authentication_types",
]

ALL_FEATURE_COLUMNS = [
    "total_attempts",
    "failed_attempts",
    "successful_attempts",
    "failure_ratio",
    "unique_destination_users",
    "unique_destination_computers",
    "unique_authentication_types",
    "unique_logon_types",
]


def _create_event_database(connection):
    connection.execute("""
        CREATE TABLE events (
            window_start INTEGER NOT NULL,
            source_user TEXT,
            source_computer TEXT,
            success TEXT NOT NULL,
            destination_user TEXT,
            destination_computer TEXT,
            authentication_type TEXT,
            logon_type TEXT
        )
    """)

    connection.execute("""
        CREATE INDEX idx_events_group
        ON events (
            window_start,
            source_user,
            source_computer
        )
    """)


def _insert_dataframe(connection, dataframe):
    """
    Insert one preprocessed CSV chunk into temporary SQLite.

    Missing values are stored as SQL NULL, allowing SQLite
    COUNT(DISTINCT ...) to match pandas nunique() behavior.
    """

    rows = []

    for row in dataframe.itertuples(index=False):
        record = row._asdict()

        timestamp = float(record["time"])

        if not math.isfinite(timestamp):
            continue

        window_start = (
            math.floor(timestamp / WINDOW_SECONDS)
            * WINDOW_SECONDS
        )

        values = []

        for column in REQUIRED_COLUMNS:
            value = record[column]

            if pd.isna(value):
                value = None
            else:
                value = str(value) if column != "time" else value

            values.append(value)

        rows.append((
            int(window_start),
            values[1],
            values[3],
            values[8],
            values[2],
            values[4],
            values[5],
            values[6],
        ))

    if rows:
        connection.executemany(
            """
            INSERT INTO events (
                window_start,
                source_user,
                source_computer,
                success,
                destination_user,
                destination_computer,
                authentication_type,
                logon_type
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )


def _create_feature_table(connection):
    """
    Aggregate all records across the complete five-minute
    windows, including records from different CSV chunks.
    """

    connection.execute("""
        CREATE TABLE features AS
        SELECT
            window_start,
            source_user,
            source_computer,

            COUNT(*) AS total_attempts,

            SUM(
                CASE
                    WHEN success = 'Failure' THEN 1
                    ELSE 0
                END
            ) AS failed_attempts,

            SUM(
                CASE
                    WHEN success = 'Success' THEN 1
                    ELSE 0
                END
            ) AS successful_attempts,

            COUNT(DISTINCT destination_user)
                AS unique_destination_users,

            COUNT(DISTINCT destination_computer)
                AS unique_destination_computers,

            COUNT(DISTINCT authentication_type)
                AS unique_authentication_types,

            COUNT(DISTINCT logon_type)
                AS unique_logon_types

        FROM events

        GROUP BY
            window_start,
            source_user,
            source_computer

        ORDER BY
            window_start,
            source_user,
            source_computer
    """)

    connection.execute("""
        CREATE INDEX idx_features_order
        ON features (
            window_start,
            source_user,
            source_computer
        )
    """)

    connection.execute("""
        ALTER TABLE features
        ADD COLUMN failure_ratio REAL
    """)

    connection.execute("""
        UPDATE features
        SET failure_ratio =
            CAST(failed_attempts AS REAL)
            / total_attempts
    """)

    connection.commit()


def _feature_batches(connection, feature_columns, batch_size):
    """
    Yield feature DataFrames in bounded batches.

    The model receives features in its original trained order.
    """

    selected_columns = [
        "window_start",
        "source_user",
        "source_computer",
        *ALL_FEATURE_COLUMNS,
    ]

    cursor = connection.execute(
        f"""
        SELECT {", ".join(selected_columns)}
        FROM features
        ORDER BY
            window_start,
            source_user,
            source_computer
        """
    )

    while True:
        rows = cursor.fetchmany(batch_size)

        if not rows:
            break

        dataframe = pd.DataFrame(
            rows,
            columns=selected_columns,
        )

        for column in ALL_FEATURE_COLUMNS:
            dataframe[column] = pd.to_numeric(
                dataframe[column],
                errors="raise",
            ).astype("float64")

        dataframe["window_start"] = (
            dataframe["window_start"].astype("int64")
        )

        yield dataframe


def run_ml_detection_streaming(
    csv_path: str | Path,
    detector,
    chunk_size: int = CHUNK_SIZE,
    prediction_batch_size: int = PREDICTION_BATCH_SIZE,
    db_path=None,
    processing_run_id: str | None = None,
) -> dict:
    """
    Run ML anomaly detection on a large authentication CSV.

    Processing:
      1. Read CSV in bounded chunks.
      2. Apply existing preprocessing.
      3. Store events in temporary SQLite.
      4. Aggregate complete five-minute windows.
      5. Predict in batches using the existing trained model.
      6. Generate alerts using the existing alert generator.
      7. Save alerts through the existing SQLite repository.

    Returns the same principal result fields as run_ml_detection.
    """

    if not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")

    if (
        not isinstance(prediction_batch_size, int)
        or prediction_batch_size <= 0
    ):
        raise ValueError(
            "prediction_batch_size must be a positive integer"
        )

    if detector is None:
        raise ValueError("A trained anomaly detector is required")

    if not getattr(detector, "is_trained", False):
        raise ValueError("The anomaly detector must be trained")

    feature_columns = getattr(
        detector,
        "feature_columns",
        None,
    )

    if not feature_columns:
        feature_columns = getattr(
            detector,
            "feature_columns_",
            None,
        )

    if not feature_columns:
        raise ValueError(
            "Detector does not contain trained feature columns"
        )

    missing_features = [
        column
        for column in feature_columns
        if column not in ALL_FEATURE_COLUMNS
    ]

    if missing_features:
        raise ValueError(
            f"Unsupported trained features: {missing_features}"
        )

    csv_path = Path(csv_path)

    if not csv_path.is_file():
        raise FileNotFoundError(
            f"CSV file not found: {csv_path}"
        )

    total_records = 0
    valid_records = 0
    total_windows = 0
    anomaly_count = 0
    alerts_saved = 0
    

    # A separate temporary SQLite database prevents the large
    # intermediate dataset from being held in application RAM.
    with tempfile.TemporaryDirectory(
        prefix="soc-ml-"
    ) as temporary_directory:

        temporary_database = (
            Path(temporary_directory) / "authentication.db"
        )

        connection = sqlite3.connect(
            temporary_database
        )

        try:
            _create_event_database(connection)

            # Read and preprocess the CSV incrementally.
            try:
                with open_ml_csv_chunks(
                    csv_path,
                    chunk_size=chunk_size,
                ) as csv_chunks:

                 for raw_chunk in csv_chunks:
                    total_records += len(raw_chunk)

                    cleaned = preprocess_authentication_data(
                        raw_chunk
                    )

                    if cleaned.empty:
                        continue

                    valid_records += len(cleaned)

                    _insert_dataframe(
                        connection,
                        cleaned,
                    )

                    # Commit periodically to limit transaction size.
                    connection.commit()

            except pd.errors.EmptyDataError as exc:
                raise ValueError(
                    "CSV file contains no readable data"
                ) from exc

            except pd.errors.ParserError:
                raise ValueError(
                    "Invalid CSV file."
                ) from None

            if valid_records == 0:
                raise ValueError(
                    "No valid authentication records after preprocessing"
                )

            # Aggregate across all chunks, not separately per chunk.
            _create_feature_table(connection)

            total_windows = connection.execute(
                "SELECT COUNT(*) FROM features"
            ).fetchone()[0]

            if total_windows == 0:
                raise ValueError(
                    "No features could be generated from the CSV"
                )

            # Predict in bounded batches.
            for features in _feature_batches(
                connection,
                feature_columns,
                prediction_batch_size,
            ):
                X = features.loc[:, feature_columns]

                predictions = detector.predict(X)

                alerts = generate_ml_alerts(
                    features,
                    predictions,
                )

                anomaly_count += len(alerts)

                if alerts:
                    saved_ids = save_ml_alerts(
                        alerts,
                        db_path=db_path,
                        processing_run_id=processing_run_id,
                    )

                    alerts_saved += len(saved_ids)
                     # Release batch-local references before processing
                     # the next prediction batch.
                    del saved_ids
                    del alerts
                    

        finally:
            connection.close()

    return {
        "records_processed": total_records,
        "valid_records": valid_records,
        "total_windows": total_windows,
        "anomaly_count": anomaly_count,
        "alerts_saved": alerts_saved,
    }