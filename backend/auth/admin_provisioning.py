"""Secure, atomic provisioning of the initial administrator."""

import sqlite3
import time

from pathlib import Path

from backend.auth.password_service import (
    hash_password,
    validate_encoded_hash,
)

from backend.auth.user_repository import (
    normalize_username,
)

from backend.database.connection import (
    connection_scope,
)


class AdminProvisioningError(RuntimeError):
    """Base administrator provisioning error."""


class AdministratorAlreadyExistsError(
    AdminProvisioningError
):
    """Initial administrator provisioning is unavailable."""


class UsernameAlreadyExistsError(
    AdminProvisioningError
):
    """The requested username is already registered."""


class ProvisioningDatabaseError(
    AdminProvisioningError
):
    """The authentication database is unavailable."""


def _validate_database_path(
    db_path: str | Path,
) -> Path:
    """Require an explicitly selected existing database."""

    if not isinstance(db_path, (str, Path)):
        raise ProvisioningDatabaseError(
            "An existing database must be selected."
        )

    if isinstance(db_path, str) and not db_path.strip():
        raise ProvisioningDatabaseError(
            "An existing database must be selected."
        )

    database = Path(db_path).resolve()

    if not database.is_file():
        raise ProvisioningDatabaseError(
            "The selected database does not exist."
        )

    return database


def _check_authentication_schema(
    connection: sqlite3.Connection,
) -> None:
    """Require initialized authentication tables."""

    rows = connection.execute(
        """
        SELECT name
        FROM sqlite_master
        WHERE type = 'table'
        AND name IN ('users', 'auth_sessions')
        """
    ).fetchall()

    tables = {row["name"] for row in rows}

    if tables != {"users", "auth_sessions"}:
        raise ProvisioningDatabaseError(
            "Authentication schema is not initialized."
        )


def _check_administrator_absence(
    connection: sqlite3.Connection,
) -> None:
    """Reject provisioning if any administrator exists."""

    existing = connection.execute(
        """
        SELECT id
        FROM users
        WHERE role = ?
        LIMIT 1
        """,
        ("ADMIN",),
    ).fetchone()

    if existing is not None:
        raise AdministratorAlreadyExistsError(
            "An administrator already exists. "
            "Initial provisioning is unavailable."
        )


def _check_username_availability(
    connection: sqlite3.Connection,
    username: str,
) -> None:
    """Reject an existing normalized username."""

    existing = connection.execute(
        """
        SELECT id
        FROM users
        WHERE username = ?
        LIMIT 1
        """,
        (username,),
    ).fetchone()

    if existing is not None:
        raise UsernameAlreadyExistsError(
            "The requested username already exists."
        )


def provision_initial_admin(
    username: str,
    password: str,
    *,
    db_path: str | Path,
) -> dict:
    """Create the initial administrator atomically.

    This operation is intended for a trusted local
    administrator, not an HTTP registration endpoint.

    The database must already contain the authentication
    schema. Existing administrators, including disabled
    administrators, prevent initial provisioning.

    Password hashing is performed outside the SQLite
    write transaction to minimize database lock duration.

    The returned dictionary contains public account
    metadata only.
    """

    database = _validate_database_path(db_path)

    normalized_username = normalize_username(
        username
    )

    try:

        # Preliminary checks avoid unnecessary hashing.
        # These checks are repeated under a write lock.

        with connection_scope(database) as connection:

            _check_authentication_schema(connection)

            _check_administrator_absence(connection)

            _check_username_availability(
                connection,
                normalized_username,
            )

        password_hash = hash_password(password)

        validate_encoded_hash(password_hash)

        with connection_scope(database) as connection:

            # Serialize concurrent provisioning attempts.

            connection.execute("BEGIN IMMEDIATE")

            _check_authentication_schema(connection)

            _check_administrator_absence(connection)

            _check_username_availability(
                connection,
                normalized_username,
            )

            now = int(time.time())

            cursor = connection.execute(
                """
                INSERT INTO users (
                    username,
                    password_hash,
                    role,
                    is_active,
                    created_at,
                    updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    normalized_username,
                    password_hash,
                    "ADMIN",
                    1,
                    now,
                    now,
                ),
            )

            user_id = cursor.lastrowid

            row = connection.execute(
                """
                SELECT
                    id,
                    username,
                    role,
                    is_active,
                    created_at,
                    updated_at
                FROM users
                WHERE id = ?
                """,
                (user_id,),
            ).fetchone()

            if row is None:
                raise ProvisioningDatabaseError(
                    "Administrator creation could not be confirmed."
                )

            result = {
                "id": row["id"],
                "username": row["username"],
                "role": row["role"],
                "is_active": bool(row["is_active"]),
                "created_at": row["created_at"],
                "updated_at": row["updated_at"],
            }

        # Return only after the transaction commits.

        return result

    except sqlite3.Error:

        raise ProvisioningDatabaseError(
            "Administrator provisioning could not be completed."
        ) from None
