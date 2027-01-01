
import re
import time
from pathlib import Path

from backend.auth.user_repository import validate_user_id
from backend.database.connection import connection_scope


TOKEN_HASH_PATTERN = re.compile(
    r"[0-9a-f]{64}",
    re.ASCII,
)

SESSION_IDLE_TIMEOUT = 30 * 60
SESSION_ABSOLUTE_TIMEOUT = 8 * 60 * 60


def validate_token_hash(token_hash: str) -> str:
    """Validate a lowercase SHA-256 token digest."""

    if (
        not isinstance(token_hash, str)
        or TOKEN_HASH_PATTERN.fullmatch(token_hash) is None
    ):
        raise ValueError("Invalid token hash.")

    return token_hash


def _current_timestamp() -> int:
    return int(time.time())


def create_session(
    user_id: int,
    token_hash: str,
    csrf_token_hash: str,
    *,
    db_path: str | Path,
    expected_password_hash: str,
) -> dict:
    """Create a session for an active authenticated user."""

    validate_user_id(user_id)
    validate_token_hash(token_hash)
    validate_token_hash(csrf_token_hash)

    if not isinstance(expected_password_hash, str):
        raise ValueError("Invalid authentication credentials.")

    if token_hash == csrf_token_hash:
        raise ValueError(
            "Session and CSRF token hashes must differ."
        )

    now = _current_timestamp()
    expires_at = now + SESSION_ABSOLUTE_TIMEOUT

    with connection_scope(db_path) as connection:
        connection.execute("BEGIN IMMEDIATE")

        user = connection.execute(
            """
            SELECT id, is_active, password_hash
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()

        if (
            user is None
            or not user["is_active"]
            or user["password_hash"] != expected_password_hash
        ):
            raise ValueError(
                "Account is unavailable or credentials changed."
            )

        cursor = connection.execute(
            """
            INSERT INTO auth_sessions (
                user_id,
                token_hash,
                csrf_token_hash,
                created_at,
                last_seen_at,
                expires_at,
                revoked_at
            )
            VALUES (?, ?, ?, ?, ?, ?, NULL)
            """,
            (
                user_id,
                token_hash,
                csrf_token_hash,
                now,
                now,
                expires_at,
            ),
        )

        return {
            "id": cursor.lastrowid,
            "user_id": user_id,
            "created_at": now,
            "last_seen_at": now,
            "expires_at": expires_at,
        }


def get_active_session(
    token_hash: str,
    *,
    db_path: str | Path,
    touch: bool = True,
) -> dict | None:
    """
    Retrieve a valid session and its current user identity.

    Reject revoked, expired, idle and disabled sessions.
    The result is for internal authentication use only.
    """

    validate_token_hash(token_hash)

    if type(touch) is not bool:
        raise ValueError("Invalid session touch option.")

    with connection_scope(db_path) as connection:

        if touch:
            connection.execute("BEGIN IMMEDIATE")

        now = _current_timestamp()
        idle_cutoff = now - SESSION_IDLE_TIMEOUT

        row = connection.execute(
            """
            SELECT
                s.id AS session_id,
                s.user_id,
                s.csrf_token_hash,
                s.created_at,
                s.last_seen_at,
                s.expires_at,
                u.username,
                u.role
            FROM auth_sessions AS s
            INNER JOIN users AS u
                ON u.id = s.user_id
            WHERE s.token_hash = ?
              AND s.revoked_at IS NULL
              AND s.expires_at > ?
              AND s.last_seen_at > ?
              AND s.created_at <= ?
              AND s.last_seen_at <= ?
              AND u.is_active = 1
            """,
            (
                token_hash,
                now,
                idle_cutoff,
                now,
                now,
            ),
        ).fetchone()

        if row is None:
            return None

        session = dict(row)

        if touch:
            connection.execute(
                """
                UPDATE auth_sessions
                SET last_seen_at = ?
                WHERE id = ?
                """,
                (
                    now,
                    session["session_id"],
                ),
            )

            session["last_seen_at"] = now

        return session


def revoke_session(
    token_hash: str,
    *,
    db_path: str | Path,
) -> bool:
    """Revoke one session."""

    validate_token_hash(token_hash)

    now = _current_timestamp()

    with connection_scope(db_path) as connection:
        cursor = connection.execute(
            """
            UPDATE auth_sessions
            SET revoked_at = MAX(?, created_at)
            WHERE token_hash = ?
              AND revoked_at IS NULL
            """,
            (now, token_hash),
        )

        return cursor.rowcount == 1


def revoke_all_user_sessions(
    user_id: int,
    *,
    db_path: str | Path,
) -> int:
    """Revoke every non-revoked session for a user."""

    validate_user_id(user_id)

    now = _current_timestamp()

    with connection_scope(db_path) as connection:
        cursor = connection.execute(
            """
            UPDATE auth_sessions
            SET revoked_at = MAX(?, created_at)
            WHERE user_id = ?
              AND revoked_at IS NULL
            """,
            (now, user_id),
        )

        return cursor.rowcount


def cleanup_expired_sessions(
    *,
    db_path: str | Path,
) -> int:
    """Remove expired or idle sessions."""

    now = _current_timestamp()
    idle_cutoff = now - SESSION_IDLE_TIMEOUT

    with connection_scope(db_path) as connection:
        cursor = connection.execute(
            """
            DELETE FROM auth_sessions
            WHERE expires_at <= ?
               OR last_seen_at <= ?
            """,
            (
                now,
                idle_cutoff,
            ),
        )

        return cursor.rowcount
