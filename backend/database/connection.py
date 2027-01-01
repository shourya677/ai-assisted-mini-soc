from contextlib import contextmanager
from pathlib import Path
import sqlite3
from typing import Iterator


# Database location:
# backend/database/soc.db
DATABASE_DIR = Path(__file__).resolve().parent
DB_PATH = DATABASE_DIR / "soc.db"

# SQLite connection settings
CONNECTION_TIMEOUT = 10
BUSY_TIMEOUT_MS = 10000


def get_connection(
    db_path: str | Path | None = None,
) -> sqlite3.Connection:
    """
    Create and return a SQLite database connection.

    Args:
        db_path: Optional custom database path.
                 Useful for isolated tests.

    Returns:
        An open SQLite connection.
    """

    database_path = Path(db_path) if db_path is not None else DB_PATH

    # Create the parent directory if it does not exist.
    database_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    connection = sqlite3.connect(
        str(database_path),
        timeout=CONNECTION_TIMEOUT,
    )

    try:
        # Return rows that support column-name access.
        connection.row_factory = sqlite3.Row

        # Enforce foreign-key constraints.
        connection.execute("PRAGMA foreign_keys = ON")

        # Configure SQLite busy timeout.
        connection.execute(
            f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}"
        )
    except BaseException:
        connection.close()
        raise

    return connection


@contextmanager
def connection_scope(
    db_path: str | Path | None = None,
) -> Iterator[sqlite3.Connection]:
    """
    Provide a safely managed database connection.

    Successful operations are committed.
    Failed operations are rolled back.
    Connections are always closed.
    """

    connection = get_connection(db_path)

    try:
        yield connection
        connection.commit()

    except BaseException:
        connection.rollback()
        raise

    finally:
        connection.close()
