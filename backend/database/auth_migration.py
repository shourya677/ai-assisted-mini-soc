
from pathlib import Path
import sqlite3

from backend.database.connection import connection_scope


AUTH_SCHEMA_PATH = (
    Path(__file__).resolve().parent / "auth_schema.sql"
)


def _load_schema_statements() -> list[str]:
    """
    Load complete SQL statements from the trusted
    authentication schema file.
    """

    if not AUTH_SCHEMA_PATH.is_file():
        raise FileNotFoundError(
            "Authentication schema file not found."
        )

    schema = AUTH_SCHEMA_PATH.read_text(
        encoding="utf-8-sig"
    )

    statements = []
    buffer = ""

    for line in schema.splitlines(keepends=True):
        buffer += line

        if sqlite3.complete_statement(buffer):
            statement = buffer.strip()

            if statement:
                statements.append(statement)

            buffer = ""

    remaining_lines = [
        line.strip()
        for line in buffer.splitlines()
        if line.strip()
        and not line.lstrip().startswith("--")
    ]

    if remaining_lines:
        raise ValueError(
            "Authentication schema contains "
            "an incomplete SQL statement."
        )

    if not statements:
        raise ValueError(
            "Authentication schema is empty."
        )

    return statements


def _verify_auth_schema(
    connection: sqlite3.Connection,
) -> None:
    """
    Verify that required authentication tables,
    columns and foreign-key relationships exist.
    """

    required_columns = {
        "users": {
            "id",
            "username",
            "password_hash",
            "role",
            "is_active",
            "created_at",
            "updated_at",
        },
        "auth_sessions": {
            "id",
            "user_id",
            "token_hash",
            "csrf_token_hash",
            "created_at",
            "last_seen_at",
            "expires_at",
            "revoked_at",
        },
    }

    for table, expected_columns in required_columns.items():
        rows = connection.execute(
            f"PRAGMA table_info({table})"
        ).fetchall()

        actual_columns = {
            row["name"]
            for row in rows
        }

        if not expected_columns.issubset(actual_columns):
            raise RuntimeError(
                f"Invalid authentication table: {table}"
            )

    foreign_keys = connection.execute(
        "PRAGMA foreign_key_list(auth_sessions)"
    ).fetchall()

    valid_relationship = any(
        row["table"] == "users"
        and row["from"] == "user_id"
        and row["to"] == "id"
        and row["on_delete"].upper() == "CASCADE"
        for row in foreign_keys
    )

    if not valid_relationship:
        raise RuntimeError(
            "Authentication session foreign key "
            "is missing or invalid."
        )


def initialize_auth_schema(
    db_path: str | Path,
) -> None:
    """
    Apply the additive authentication migration
    to an explicitly selected SQLite database.

    Existing SOC records are preserved.
    Repeated execution is supported.
    """

    database_path = Path(db_path)

    if not database_path.is_file():
        raise FileNotFoundError(
            "Target database does not exist."
        )

    statements = _load_schema_statements()

    with connection_scope(database_path) as connection:
        connection.execute("BEGIN IMMEDIATE")

        for statement in statements:
            connection.execute(statement)

        _verify_auth_schema(connection)

        violations = connection.execute(
            "PRAGMA foreign_key_check(auth_sessions)"
        ).fetchall()

        if violations:
            raise RuntimeError(
                "Authentication foreign-key "
                "integrity check failed."
            )
