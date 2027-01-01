from pathlib import Path

from backend.database.connection import connection_scope, DB_PATH


SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


def initialize_database(
    db_path: str | Path | None = None,
) -> None:
    """
    Initialize the SQLite database and apply safe,
    additive migrations.

    Existing records are preserved.
    """

    if not SCHEMA_PATH.exists():
        raise FileNotFoundError(
            f"Database schema file not found: {SCHEMA_PATH}"
        )

    schema = SCHEMA_PATH.read_text(encoding="utf-8")

    with connection_scope(db_path) as connection:
        connection.executescript(schema)

        # Add processing_run_id to existing databases.
        columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(ml_alerts)"
            ).fetchall()
        }

        if "processing_run_id" not in columns:
            connection.execute(
                """
                ALTER TABLE ml_alerts
                ADD COLUMN processing_run_id TEXT
                """
            )

        # Index alerts by their processing run.
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_ml_alerts_processing_run
            ON ml_alerts(processing_run_id)
            """
        )


if __name__ == "__main__":
    initialize_database()

    print("Database initialized successfully!")
    print("Database location:", DB_PATH)
