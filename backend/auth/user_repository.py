
import re
import time
from pathlib import Path

from backend.auth.password_service import (
    InvalidPasswordHashError,
    validate_encoded_hash,
)

from backend.database.connection import connection_scope


VALID_ROLES = frozenset({
    "ADMIN",
    "ANALYST",
    "VIEWER",
})

USERNAME_PATTERN = re.compile(
    r"[A-Za-z0-9_.-]{3,64}",
    re.ASCII,
)


def normalize_username(username: str) -> str:
    """Validate and normalize a login username."""

    if not isinstance(username, str):
        raise ValueError("Username must be a string.")

    if USERNAME_PATTERN.fullmatch(username) is None:
        raise ValueError(
            "Username must contain 3-64 permitted characters."
        )

    return username.lower()


def validate_role(role: str) -> str:
    """Validate an authentication role."""

    if not isinstance(role, str) or role not in VALID_ROLES:
        raise ValueError("Invalid user role.")

    return role


def validate_user_id(user_id: int) -> int:
    """Validate a positive integer user identifier."""

    if type(user_id) is not int or user_id < 1:
        raise ValueError("Invalid user identifier.")

    return user_id


def validate_password_hash(password_hash: str) -> str:
    """Validate a supported encoded Argon2id password hash."""

    try:
        return validate_encoded_hash(password_hash)

    except InvalidPasswordHashError:
        raise ValueError(
            "Invalid password hash."
        ) from None


def _public_user(row) -> dict | None:
    """Return user information without password credentials."""

    if row is None:
        return None

    return {
        "id": row["id"],
        "username": row["username"],
        "role": row["role"],
        "is_active": bool(row["is_active"]),
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def create_user(
    username: str,
    password_hash: str,
    *,
    db_path: str | Path,
    role: str = "VIEWER",
) -> dict:
    """Create a user using an already generated password hash."""

    username = normalize_username(username)
    password_hash = validate_password_hash(password_hash)
    role = validate_role(role)

    now = int(time.time())

    with connection_scope(db_path) as connection:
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
            VALUES (?, ?, ?, 1, ?, ?)
            """,
            (
                username,
                password_hash,
                role,
                now,
                now,
            ),
        )

        row = connection.execute(
            """
            SELECT *
            FROM users
            WHERE id = ?
            """,
            (cursor.lastrowid,),
        ).fetchone()

        return _public_user(row)


def get_user_by_id(
    user_id: int,
    *,
    db_path: str | Path,
) -> dict | None:
    """Retrieve public user information by ID."""

    validate_user_id(user_id)

    with connection_scope(db_path) as connection:
        row = connection.execute(
            """
            SELECT *
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()

        return _public_user(row)


def get_user_by_username(
    username: str,
    *,
    db_path: str | Path,
) -> dict | None:
    """Retrieve public user information by username."""

    username = normalize_username(username)

    with connection_scope(db_path) as connection:
        row = connection.execute(
            """
            SELECT *
            FROM users
            WHERE username = ?
            """,
            (username,),
        ).fetchone()

        return _public_user(row)


def get_user_credentials(
    username: str,
    *,
    db_path: str | Path,
) -> dict | None:
    """
    Retrieve credentials for internal authentication only.

    Never return this result directly through an API.
    """

    username = normalize_username(username)

    with connection_scope(db_path) as connection:
        row = connection.execute(
            """
            SELECT
                id,
                username,
                password_hash,
                role,
                is_active
            FROM users
            WHERE username = ?
            """,
            (username,),
        ).fetchone()

        if row is None:
            return None

        credentials = dict(row)
        credentials["is_active"] = bool(
            credentials["is_active"]
        )

        return credentials


def list_users(
    *,
    db_path: str | Path,
    limit: int = 100,
    offset: int = 0,
) -> list[dict]:
    """Return a bounded list of public user records."""

    if type(limit) is not int or not 1 <= limit <= 100:
        raise ValueError("Invalid pagination limit.")

    if type(offset) is not int or offset < 0:
        raise ValueError("Invalid pagination offset.")

    with connection_scope(db_path) as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM users
            ORDER BY id
            LIMIT ? OFFSET ?
            """,
            (limit, offset),
        ).fetchall()

        return [_public_user(row) for row in rows]


def _revoke_user_sessions(
    connection,
    user_id: int,
    now: int,
) -> None:
    """Revoke sessions within the current transaction."""

    connection.execute(
        """
        UPDATE auth_sessions
        SET revoked_at = MAX(?, created_at)
        WHERE user_id = ?
          AND revoked_at IS NULL
        """,
        (now, user_id),
    )


def update_user_role(
    user_id: int,
    role: str,
    *,
    db_path: str | Path,
) -> bool:
    """Change a user's role and revoke existing sessions."""

    validate_user_id(user_id)
    validate_role(role)

    now = int(time.time())

    with connection_scope(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")

        cursor = connection.execute(
            """
            UPDATE users
            SET role = ?,
                updated_at = MAX(?, updated_at)
            WHERE id = ?
            """,
            (role, now, user_id),
        )

        if cursor.rowcount != 1:
            return False

        _revoke_user_sessions(
            connection,
            user_id,
            now,
        )

        return True


def set_user_active(
    user_id: int,
    is_active: bool,
    *,
    db_path: str | Path,
) -> bool:
    """Enable or disable an account and revoke its sessions."""

    validate_user_id(user_id)

    if type(is_active) is not bool:
        raise ValueError("Invalid account status.")

    now = int(time.time())

    with connection_scope(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")

        cursor = connection.execute(
            """
            UPDATE users
            SET is_active = ?,
                updated_at = MAX(?, updated_at)
            WHERE id = ?
            """,
            (int(is_active), now, user_id),
        )

        if cursor.rowcount != 1:
            return False

        _revoke_user_sessions(
            connection,
            user_id,
            now,
        )

        return True


def update_password_hash(
    user_id: int,
    password_hash: str,
    *,
    db_path: str | Path,
) -> bool:
    """Replace a password hash and revoke existing sessions."""

    validate_user_id(user_id)
    password_hash = validate_password_hash(password_hash)

    now = int(time.time())

    with connection_scope(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")

        cursor = connection.execute(
            """
            UPDATE users
            SET password_hash = ?,
                updated_at = MAX(?, updated_at)
            WHERE id = ?
            """,
            (password_hash, now, user_id),
        )

        if cursor.rowcount != 1:
            return False

        _revoke_user_sessions(
            connection,
            user_id,
            now,
        )

        return True
