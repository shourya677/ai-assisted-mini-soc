
import hashlib
import sqlite3

import pytest

from backend.database.connection import connection_scope

from backend.database.init_db import (
    initialize_database,
)

from backend.database.auth_migration import (
    initialize_auth_schema,
)

from backend.database import auth_migration

from backend.auth import session_repository

from backend.auth.password_service import hash_password

from backend.auth.user_repository import (
    normalize_username,
    validate_role,
    validate_user_id,
    create_user,
    get_user_by_id,
    get_user_by_username,
    get_user_credentials,
    list_users,
    update_user_role,
    set_user_active,
    update_password_hash,
)

from backend.auth.session_repository import (
    create_session,
    get_active_session,
    revoke_session,
    revoke_all_user_sessions,
    cleanup_expired_sessions,
)


# Synthetic credentials used exclusively for repository tests.
# Generate valid Argon2id hashes once per module import.

HASH_A = hash_password(
    "Synthetic repository password A"
)

HASH_B = hash_password(
    "Synthetic repository password B"
)


NOW = 1_800_000_000


def digest(value):
    return hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "auth-test.db"

    connection = sqlite3.connect(str(path))
    connection.close()

    initialize_auth_schema(path)

    return path


@pytest.fixture
def user(db):
    return create_user(
        "TestAdmin",
        HASH_A,
        role="ADMIN",
        db_path=db,
    )


@pytest.fixture
def clock(monkeypatch):
    state = {"now": NOW}

    monkeypatch.setattr(
        session_repository,
        "_current_timestamp",
        lambda: state["now"],
    )

    return state


@pytest.fixture
def session(db, user, clock):
    token = digest("session-token")
    csrf = digest("csrf-token")

    result = create_session(
        user["id"],
        token,
        csrf,
        db_path=db,
        expected_password_hash=HASH_A,
    )

    return {
        **result,
        "token": token,
        "csrf": csrf,
    }


# ==========================================
# SCHEMA AND MIGRATION TESTS
# ==========================================


def test_auth_tables_created(db):
    with connection_scope(db) as connection:
        tables = {
            row["name"]
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'table'
                """
            )
        }

    assert {"users", "auth_sessions"} <= tables


def test_migration_is_idempotent(db, user):
    initialize_auth_schema(db)
    initialize_auth_schema(db)

    assert get_user_by_id(
        user["id"],
        db_path=db,
    ) == user


def test_missing_database_rejected(tmp_path):
    missing = tmp_path / "missing.db"

    with pytest.raises(FileNotFoundError):
        initialize_auth_schema(missing)

    assert not missing.exists()


def test_migration_preserves_soc_records(tmp_path):
    path = tmp_path / "soc-test.db"

    initialize_database(path)

    with connection_scope(path) as connection:
        connection.execute(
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
                "Test rule",
                "192.0.2.10",
                5,
                "HIGH",
                "Synthetic test alert",
            ),
        )

        before = [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM alerts"
            )
        ]

    initialize_auth_schema(path)

    with connection_scope(path) as connection:
        after = [
            tuple(row)
            for row in connection.execute(
                "SELECT * FROM alerts"
            )
        ]

    assert before == after
    assert len(after) == 1


def test_failed_migration_rolls_back(
    tmp_path,
    monkeypatch,
):
    path = tmp_path / "rollback-test.db"

    connection = sqlite3.connect(str(path))
    connection.close()

    schema = tmp_path / "invalid-schema.sql"

    schema.write_text(
        """
        CREATE TABLE rollback_probe (
            id INTEGER PRIMARY KEY
        );

        CREATE TABLE broken (
            invalid SQL syntax !!!
        );
        """,
        encoding="utf-8",
    )

    monkeypatch.setattr(
        auth_migration,
        "AUTH_SCHEMA_PATH",
        schema,
    )

    with pytest.raises(sqlite3.DatabaseError):
        initialize_auth_schema(path)

    with connection_scope(path) as connection:
        row = connection.execute(
            """
            SELECT name
            FROM sqlite_master
            WHERE name = 'rollback_probe'
            """
        ).fetchone()

    assert row is None


def test_foreign_keys_enabled(db):
    with connection_scope(db) as connection:
        result = connection.execute(
            "PRAGMA foreign_keys"
        ).fetchone()[0]

    assert result == 1


def test_database_integrity(db):
    with connection_scope(db) as connection:
        result = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

    assert result == "ok"


def test_auth_indexes_exist(db):
    with connection_scope(db) as connection:
        indexes = {
            row["name"]
            for row in connection.execute(
                """
                SELECT name
                FROM sqlite_master
                WHERE type = 'index'
                """
            )
        }

    expected = {
        "idx_users_role",
        "idx_auth_sessions_user_id",
        "idx_auth_sessions_expires_at",
        "idx_auth_sessions_user_revoked",
    }

    assert expected <= indexes


# ==========================================
# USER VALIDATION TESTS
# ==========================================


@pytest.mark.parametrize(
    "username,expected",
    [
        ("TestAdmin", "testadmin"),
        ("ANALYST01", "analyst01"),
        ("user.name", "user.name"),
        ("user_name", "user_name"),
        ("user-name", "user-name"),
        ("abc", "abc"),
        ("a" * 64, "a" * 64),
    ],
)
def test_valid_usernames(username, expected):
    assert normalize_username(username) == expected


@pytest.mark.parametrize(
    "username",
    [
        "",
        "ab",
        "a" * 65,
        "user name",
        " user",
        "user ",
        "user@name",
        "user/name",
        "user\\name",
        "user\nname",
        "user\x00name",
        "नाम",
        None,
        123,
    ],
)
def test_invalid_usernames(username):
    with pytest.raises(ValueError):
        normalize_username(username)


@pytest.mark.parametrize(
    "role",
    ["ADMIN", "ANALYST", "VIEWER"],
)
def test_valid_roles(role):
    assert validate_role(role) == role


@pytest.mark.parametrize(
    "role",
    ["admin", "ROOT", "", None, 123],
)
def test_invalid_roles(role):
    with pytest.raises(ValueError):
        validate_role(role)


@pytest.mark.parametrize(
    "user_id",
    [0, -1, True, False, "1", None, 1.5],
)
def test_invalid_user_ids(user_id):
    with pytest.raises(ValueError):
        validate_user_id(user_id)


# ==========================================
# USER REPOSITORY TESTS
# ==========================================


def test_create_user_default_role(db):
    result = create_user(
        "viewer01",
        HASH_A,
        db_path=db,
    )

    assert result["role"] == "VIEWER"
    assert result["is_active"] is True


def test_public_user_excludes_password_hash(user):
    assert "password_hash" not in user


def test_duplicate_username_rejected(db, user):
    with pytest.raises(sqlite3.IntegrityError):
        create_user(
            "TESTADMIN",
            HASH_A,
            db_path=db,
        )


def test_plaintext_password_rejected(db):
    with pytest.raises(ValueError):
        create_user(
            "testuser",
            "plaintext-password",
            db_path=db,
        )


def test_user_lookup_by_id(db, user):
    assert get_user_by_id(
        user["id"],
        db_path=db,
    ) == user


def test_user_lookup_by_username(db, user):
    assert get_user_by_username(
        "TESTADMIN",
        db_path=db,
    ) == user


def test_unknown_user_returns_none(db):
    assert get_user_by_id(
        999,
        db_path=db,
    ) is None

    assert get_user_by_username(
        "unknown",
        db_path=db,
    ) is None


def test_internal_credentials(db, user):
    credentials = get_user_credentials(
        user["username"],
        db_path=db,
    )

    assert credentials["password_hash"] == HASH_A


def test_unknown_credentials(db):
    assert get_user_credentials(
        "unknown",
        db_path=db,
    ) is None


def test_user_pagination(db, user):
    create_user(
        "seconduser",
        HASH_A,
        db_path=db,
    )

    first = list_users(
        db_path=db,
        limit=1,
        offset=0,
    )

    second = list_users(
        db_path=db,
        limit=1,
        offset=1,
    )

    assert len(first) == 1
    assert len(second) == 1
    assert first[0]["id"] != second[0]["id"]


@pytest.mark.parametrize(
    "limit",
    [0, -1, 101, True, "10", None],
)
def test_invalid_user_pagination(db, limit):
    with pytest.raises(ValueError):
        list_users(
            db_path=db,
            limit=limit,
        )


@pytest.mark.parametrize(
    "offset",
    [-1, True, "1", None],
)
def test_invalid_user_offset(db, offset):
    with pytest.raises(ValueError):
        list_users(
            db_path=db,
            offset=offset,
        )


def test_user_listing_excludes_credentials(db, user):
    assert all(
        "password_hash" not in record
        for record in list_users(db_path=db)
    )


def test_update_unknown_user(db):
    assert not update_user_role(
        999,
        "VIEWER",
        db_path=db,
    )

    assert not set_user_active(
        999,
        False,
        db_path=db,
    )

    assert not update_password_hash(
        999,
        HASH_B,
        db_path=db,
    )


# ==========================================
# SESSION CREATION TESTS
# ==========================================


def test_session_creation(session):
    assert session["expires_at"] - NOW == 28800

    assert "token_hash" not in session
    assert "csrf_token_hash" not in session


def test_active_session(db, user, session):
    result = get_active_session(
        session["token"],
        db_path=db,
    )

    assert result is not None
    assert result["user_id"] == user["id"]
    assert result["role"] == "ADMIN"


def test_unknown_session(db):
    assert get_active_session(
        digest("unknown"),
        db_path=db,
    ) is None


@pytest.mark.parametrize(
    "token",
    [
        "",
        "invalid",
        "a" * 63,
        "a" * 65,
        "G" * 64,
        "A" * 64,
        None,
    ],
)
def test_invalid_session_tokens(db, token):
    with pytest.raises(ValueError):
        get_active_session(
            token,
            db_path=db,
        )


def test_duplicate_session_token(
    db,
    user,
    session,
):
    with pytest.raises(sqlite3.IntegrityError):
        create_session(
            user["id"],
            session["token"],
            digest("another-csrf"),
            db_path=db,
            expected_password_hash=HASH_A,
        )


def test_identical_session_and_csrf_rejected(
    db,
    user,
):
    token = digest("same-token")

    with pytest.raises(ValueError):
        create_session(
            user["id"],
            token,
            token,
            db_path=db,
            expected_password_hash=HASH_A,
        )


def test_nonexistent_user_session_rejected(db):
    with pytest.raises(ValueError):
        create_session(
            999,
            digest("token"),
            digest("csrf"),
            db_path=db,
            expected_password_hash=HASH_A,
        )


def test_stale_password_rejected(db, user):
    with pytest.raises(ValueError):
        create_session(
            user["id"],
            digest("token"),
            digest("csrf"),
            db_path=db,
            expected_password_hash=HASH_B,
        )


# ==========================================
# SESSION EXPIRATION TESTS
# ==========================================


def test_session_touch_updates_activity(
    db,
    session,
    clock,
):
    clock["now"] += 60

    result = get_active_session(
        session["token"],
        db_path=db,
    )

    assert result["last_seen_at"] == NOW + 60


def test_session_without_touch(
    db,
    session,
    clock,
):
    clock["now"] += 60

    result = get_active_session(
        session["token"],
        db_path=db,
        touch=False,
    )

    assert result["last_seen_at"] == NOW


def test_session_before_idle_timeout(
    db,
    session,
    clock,
):
    clock["now"] = NOW + 1799

    assert get_active_session(
        session["token"],
        db_path=db,
        touch=False,
    ) is not None


def test_exact_idle_timeout(
    db,
    session,
    clock,
):
    clock["now"] = NOW + 1800

    assert get_active_session(
        session["token"],
        db_path=db,
    ) is None


def test_after_idle_timeout(
    db,
    session,
    clock,
):
    clock["now"] = NOW + 1801

    assert get_active_session(
        session["token"],
        db_path=db,
    ) is None


def test_before_absolute_expiration(
    db,
    session,
    clock,
):
    clock["now"] = NOW + 28799

    with connection_scope(db) as connection:
        connection.execute(
            """
            UPDATE auth_sessions
            SET last_seen_at = ?
            WHERE id = ?
            """,
            (clock["now"], session["id"]),
        )

    assert get_active_session(
        session["token"],
        db_path=db,
        touch=False,
    ) is not None


def test_exact_absolute_expiration(
    db,
    session,
    clock,
):
    clock["now"] = NOW + 28800

    with connection_scope(db) as connection:
        connection.execute(
            """
            UPDATE auth_sessions
            SET last_seen_at = ?
            WHERE id = ?
            """,
            (NOW + 28799, session["id"]),
        )

    assert get_active_session(
        session["token"],
        db_path=db,
    ) is None


def test_future_session_rejected(
    db,
    session,
    clock,
):
    clock["now"] = NOW - 1

    assert get_active_session(
        session["token"],
        db_path=db,
    ) is None


def test_expired_session_cleanup(
    db,
    session,
    clock,
):
    clock["now"] = NOW + 1800

    assert cleanup_expired_sessions(
        db_path=db,
    ) == 1

    assert get_active_session(
        session["token"],
        db_path=db,
    ) is None


def test_cleanup_preserves_active_session(
    db,
    session,
):
    assert cleanup_expired_sessions(
        db_path=db,
    ) == 0


# ==========================================
# REVOCATION AND ACCOUNT SECURITY
# ==========================================


def test_session_revocation(db, session):
    assert revoke_session(
        session["token"],
        db_path=db,
    )

    assert get_active_session(
        session["token"],
        db_path=db,
    ) is None


def test_repeated_revocation(db, session):
    assert revoke_session(
        session["token"],
        db_path=db,
    )

    assert not revoke_session(
        session["token"],
        db_path=db,
    )


def test_role_change_revokes_session(
    db,
    user,
    session,
):
    assert update_user_role(
        user["id"],
        "ANALYST",
        db_path=db,
    )

    assert get_active_session(
        session["token"],
        db_path=db,
    ) is None


def test_password_change_revokes_session(
    db,
    user,
    session,
):
    assert update_password_hash(
        user["id"],
        HASH_B,
        db_path=db,
    )

    assert get_active_session(
        session["token"],
        db_path=db,
    ) is None


def test_account_disabling_revokes_session(
    db,
    user,
    session,
):
    assert set_user_active(
        user["id"],
        False,
        db_path=db,
    )

    assert get_active_session(
        session["token"],
        db_path=db,
    ) is None


def test_disabled_account_cannot_login(db, user):
    set_user_active(
        user["id"],
        False,
        db_path=db,
    )

    with pytest.raises(ValueError):
        create_session(
            user["id"],
            digest("token"),
            digest("csrf"),
            db_path=db,
            expected_password_hash=HASH_A,
        )


def test_reactivation_does_not_restore_session(
    db,
    user,
    session,
):
    set_user_active(
        user["id"],
        False,
        db_path=db,
    )

    set_user_active(
        user["id"],
        True,
        db_path=db,
    )

    assert get_active_session(
        session["token"],
        db_path=db,
    ) is None


def test_bulk_session_revocation(
    db,
    user,
    session,
):
    create_session(
        user["id"],
        digest("second-token"),
        digest("second-csrf"),
        db_path=db,
        expected_password_hash=HASH_A,
    )

    assert revoke_all_user_sessions(
        user["id"],
        db_path=db,
    ) == 2


# ==========================================
# DATABASE CONSTRAINT TESTS
# ==========================================


def test_database_rejects_invalid_role(db, user):
    with pytest.raises(sqlite3.IntegrityError):
        with connection_scope(db) as connection:
            connection.execute(
                """
                UPDATE users
                SET role = 'SUPERUSER'
                WHERE id = ?
                """,
                (user["id"],),
            )


def test_database_rejects_invalid_account_status(
    db,
    user,
):
    with pytest.raises(sqlite3.IntegrityError):
        with connection_scope(db) as connection:
            connection.execute(
                """
                UPDATE users
                SET is_active = 5
                WHERE id = ?
                """,
                (user["id"],),
            )


def test_database_rejects_invalid_token(
    db,
    session,
):
    with pytest.raises(sqlite3.IntegrityError):
        with connection_scope(db) as connection:
            connection.execute(
                """
                UPDATE auth_sessions
                SET token_hash = 'invalid'
                WHERE id = ?
                """,
                (session["id"],),
            )


def test_database_rejects_invalid_expiration(
    db,
    session,
):
    with pytest.raises(sqlite3.IntegrityError):
        with connection_scope(db) as connection:
            connection.execute(
                """
                UPDATE auth_sessions
                SET expires_at = created_at
                WHERE id = ?
                """,
                (session["id"],),
            )


def test_database_rejects_orphan_session(
    db,
    session,
):
    with pytest.raises(sqlite3.IntegrityError):
        with connection_scope(db) as connection:
            connection.execute(
                """
                UPDATE auth_sessions
                SET user_id = 999999
                WHERE id = ?
                """,
                (session["id"],),
            )


def test_user_deletion_cascades_sessions(
    db,
    user,
    session,
):
    with connection_scope(db) as connection:
        connection.execute(
            "DELETE FROM users WHERE id = ?",
            (user["id"],),
        )

        count = connection.execute(
            """
            SELECT COUNT(*)
            FROM auth_sessions
            WHERE user_id = ?
            """,
            (user["id"],),
        ).fetchone()[0]

    assert count == 0


def test_foreign_key_integrity(db, session):
    with connection_scope(db) as connection:
        violations = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    assert violations == []
