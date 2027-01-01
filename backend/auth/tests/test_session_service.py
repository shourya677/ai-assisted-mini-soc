
"""
Secure session service integration tests.

All passwords and tokens are synthetic.
All database operations use temporary SQLite files.
"""

import sqlite3

from dataclasses import FrozenInstanceError

import pytest

from backend.auth import (
    session_repository,
    session_service,
)

from backend.auth.password_service import (
    hash_password,
)

from backend.auth.token_service import (
    generate_token,
    hash_token,
)

from backend.auth.user_repository import (
    create_user,
    update_password_hash,
    update_user_role,
    set_user_active,
)

from backend.auth.session_service import (
    IssuedSession,
    SessionIdentity,
    SessionServiceError,
    get_session_configuration,
    issue_session,
    authenticate_session,
    get_public_identity,
    verify_session_csrf,
    revoke_session,
    revoke_user_sessions,
    cleanup_sessions,
)

from backend.database.auth_migration import (
    initialize_auth_schema,
)

from backend.database.connection import (
    connection_scope,
)


NOW = 1_800_000_000


# ==========================================
# FIXTURES
# ==========================================

@pytest.fixture(scope="module")
def password_hash():

    return hash_password(
        "Synthetic session service password"
    )


@pytest.fixture(scope="module")
def replacement_hash():

    return hash_password(
        "Synthetic replacement password"
    )


@pytest.fixture
def db(tmp_path):

    path = tmp_path / "sessions.db"

    with sqlite3.connect(path):
        pass

    initialize_auth_schema(path)

    return path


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
def user(db, password_hash):

    return create_user(
        "sessionuser",
        password_hash,
        role="ANALYST",
        db_path=db,
    )


@pytest.fixture
def issued(db, user, password_hash, clock):

    return issue_session(
        user["id"],
        expected_password_hash=password_hash,
        db_path=db,
    )


@pytest.fixture
def identity(db, issued):

    result = authenticate_session(
        issued.session_token,
        db_path=db,
    )

    assert result is not None

    return result


def session_count(db):

    with connection_scope(db) as connection:

        return connection.execute(
            "SELECT COUNT(*) FROM auth_sessions"
        ).fetchone()[0]


# ==========================================
# CONFIGURATION
# ==========================================

def test_session_configuration():

    assert get_session_configuration() == {
        "idle_timeout_seconds": 1800,
        "absolute_timeout_seconds": 28800,
        "token_storage": "sha256",
        "server_side_sessions": True,
    }


# ==========================================
# SESSION ISSUANCE
# ==========================================

def test_issue_session(issued, user):

    assert isinstance(issued, IssuedSession)

    assert issued.user_id == user["id"]

    assert issued.session_id > 0


def test_session_absolute_expiration(issued):

    assert issued.created_at == NOW

    assert issued.expires_at == NOW + 28800


def test_session_token_length(issued):

    assert len(issued.session_token) == 43


def test_csrf_token_length(issued):

    assert len(issued.csrf_token) == 43


def test_independent_session_and_csrf_tokens(issued):

    assert issued.session_token != issued.csrf_token


def test_multiple_sessions_use_unique_tokens(
    db, user, issued, password_hash,
):

    second = issue_session(
        user["id"],
        expected_password_hash=password_hash,
        db_path=db,
    )

    assert second.session_token != issued.session_token

    assert second.csrf_token != issued.csrf_token

    assert second.session_id != issued.session_id


def test_issued_session_is_immutable(issued):

    with pytest.raises(FrozenInstanceError):

        issued.user_id = 999


def test_issued_session_repr_hides_credentials(issued):

    assert issued.session_token not in repr(issued)

    assert issued.csrf_token not in repr(issued)


# ==========================================
# DATABASE TOKEN STORAGE
# ==========================================

def test_only_token_digests_are_stored(db, issued):

    with connection_scope(db) as connection:

        row = connection.execute(
            """
            SELECT token_hash, csrf_token_hash
            FROM auth_sessions
            WHERE id = ?
            """,
            (issued.session_id,),
        ).fetchone()

    assert row["token_hash"] == hash_token(
        issued.session_token
    )

    assert row["csrf_token_hash"] == hash_token(
        issued.csrf_token
    )

    assert issued.session_token not in tuple(row)

    assert issued.csrf_token not in tuple(row)


def test_session_creation_stores_one_record(db, issued):

    assert session_count(db) == 1


def test_duplicate_generated_pair_is_rejected(
    db, user, password_hash, monkeypatch,
):

    pair = session_service.generate_token_pair()

    monkeypatch.setattr(
        session_service,
        "generate_token_pair",
        lambda: pair,
    )

    with pytest.raises(SessionServiceError):

        issue_session(
            user["id"],
            expected_password_hash=password_hash,
            db_path=db,
        )

    assert session_count(db) == 0


# ==========================================
# INVALID SESSION ISSUANCE
# ==========================================

def test_unknown_user_rejected(
    db, password_hash, clock,
):

    with pytest.raises(ValueError):

        issue_session(
            999,
            expected_password_hash=password_hash,
            db_path=db,
        )

    assert session_count(db) == 0


def test_disabled_user_rejected(
    db, user, password_hash, clock,
):

    set_user_active(
        user["id"],
        False,
        db_path=db,
    )

    with pytest.raises(ValueError):

        issue_session(
            user["id"],
            expected_password_hash=password_hash,
            db_path=db,
        )

    assert session_count(db) == 0


def test_stale_credentials_rejected(
    db, user, password_hash,
    replacement_hash, clock,
):

    update_password_hash(
        user["id"],
        replacement_hash,
        db_path=db,
    )

    with pytest.raises(ValueError):

        issue_session(
            user["id"],
            expected_password_hash=password_hash,
            db_path=db,
        )

    assert session_count(db) == 0


@pytest.mark.parametrize(
    "invalid",
    [None, "", "plaintext", "$argon2id$placeholder"],
)
def test_invalid_password_hash_rejected(
    db, user, invalid,
):

    with pytest.raises(ValueError):

        issue_session(
            user["id"],
            expected_password_hash=invalid,
            db_path=db,
        )

    assert session_count(db) == 0


# ==========================================
# SESSION AUTHENTICATION
# ==========================================

def test_valid_session_identity(identity, user, issued):

    assert isinstance(identity, SessionIdentity)

    assert identity.user_id == user["id"]

    assert identity.username == "sessionuser"

    assert identity.role == "ANALYST"

    assert identity.session_id == issued.session_id


def test_unknown_token_rejected(db):

    assert authenticate_session(
        generate_token(),
        db_path=db,
    ) is None


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        "",
        "invalid",
        123,
        True,
        "A" * 42,
        "A" * 44,
        b"A" * 43,
        "A" * 42 + "\x00",
    ],
)
def test_malformed_session_token_rejected(db, invalid):

    assert authenticate_session(
        invalid,
        db_path=db,
    ) is None


def test_csrf_token_cannot_authenticate(db, issued):

    assert authenticate_session(
        issued.csrf_token,
        db_path=db,
    ) is None


def test_identity_is_immutable(identity):

    with pytest.raises(FrozenInstanceError):

        identity.role = "ADMIN"


def test_identity_repr_hides_csrf_digest(identity):

    assert identity.csrf_token_hash not in repr(identity)


# ==========================================
# PUBLIC IDENTITY
# ==========================================

def test_public_identity(identity):

    assert get_public_identity(identity) == {
        "user_id": identity.user_id,
        "username": "sessionuser",
        "role": "ANALYST",
        "expires_at": identity.expires_at,
    }


def test_public_identity_excludes_credentials(identity):

    public = get_public_identity(identity)

    for field in (
        "password_hash",
        "session_token",
        "token_hash",
        "csrf_token",
        "csrf_token_hash",
        "session_id",
    ):

        assert field not in public


def test_invalid_public_identity_rejected():

    with pytest.raises(ValueError):

        get_public_identity({})


# ==========================================
# SESSION ACTIVITY AND EXPIRATION
# ==========================================

def test_validation_does_not_touch_by_default(
    db, issued, clock,
):

    clock["now"] += 100

    result = authenticate_session(
        issued.session_token,
        db_path=db,
    )

    assert result.last_seen_at == NOW


def test_explicit_activity_update(
    db, issued, clock,
):

    clock["now"] += 100

    result = authenticate_session(
        issued.session_token,
        db_path=db,
        touch=True,
    )

    assert result.last_seen_at == NOW + 100


@pytest.mark.parametrize(
    "invalid",
    [None, 0, 1, "true", []],
)
def test_invalid_touch_option(db, issued, invalid):

    with pytest.raises(ValueError):

        authenticate_session(
            issued.session_token,
            db_path=db,
            touch=invalid,
        )


@pytest.mark.parametrize(
    "elapsed, active",
    [
        (1799, True),
        (1800, False),
        (1801, False),
    ],
)
def test_idle_expiration_boundary(
    db, issued, clock, elapsed, active,
):

    clock["now"] += elapsed

    result = authenticate_session(
        issued.session_token,
        db_path=db,
    )

    assert (result is not None) is active


def test_activity_extends_idle_window(
    db, issued, clock,
):

    clock["now"] += 1700

    assert authenticate_session(
        issued.session_token,
        db_path=db,
        touch=True,
    ) is not None

    clock["now"] += 1700

    assert authenticate_session(
        issued.session_token,
        db_path=db,
    ) is not None


def test_expired_session_cannot_be_revived(
    db, issued, clock,
):

    clock["now"] += 1800

    assert authenticate_session(
        issued.session_token,
        db_path=db,
        touch=True,
    ) is None


@pytest.mark.parametrize(
    "elapsed, active",
    [
        (28799, True),
        (28800, False),
        (28801, False),
    ],
)
def test_absolute_expiration_boundary(
    db, issued, clock, elapsed, active,
):

    # Simulate recent valid activity to isolate
    # the absolute expiration boundary.

    with connection_scope(db) as connection:

        connection.execute(
            """
            UPDATE auth_sessions
            SET last_seen_at = ?
            WHERE id = ?
            """,
            (NOW + 28000, issued.session_id),
        )

    clock["now"] += elapsed

    result = authenticate_session(
        issued.session_token,
        db_path=db,
    )

    assert (result is not None) is active


def test_future_session_rejected(
    db, issued, clock,
):

    clock["now"] -= 1

    assert authenticate_session(
        issued.session_token,
        db_path=db,
    ) is None


# ==========================================
# CSRF TOKEN ASSOCIATION
# ==========================================

def test_correct_csrf_token(identity, issued):

    assert verify_session_csrf(
        identity,
        issued.csrf_token,
    )


def test_session_token_is_not_csrf_token(
    identity, issued,
):

    assert not verify_session_csrf(
        identity,
        issued.session_token,
    )


def test_unrelated_csrf_token_rejected(identity):

    assert not verify_session_csrf(
        identity,
        generate_token(),
    )


def test_cross_session_csrf_rejected(
    db, user, identity, password_hash,
):

    second = issue_session(
        user["id"],
        expected_password_hash=password_hash,
        db_path=db,
    )

    assert not verify_session_csrf(
        identity,
        second.csrf_token,
    )


@pytest.mark.parametrize(
    "invalid",
    [None, "", 123, True, "invalid"],
)
def test_invalid_csrf_token(identity, invalid):

    assert not verify_session_csrf(
        identity,
        invalid,
    )


def test_invalid_csrf_identity(issued):

    assert not verify_session_csrf(
        None,
        issued.csrf_token,
    )


# ==========================================
# SESSION REVOCATION
# ==========================================

def test_revoke_session(db, issued):

    assert revoke_session(
        issued.session_token,
        db_path=db,
    )

    assert authenticate_session(
        issued.session_token,
        db_path=db,
    ) is None


def test_repeated_revocation(db, issued):

    assert revoke_session(
        issued.session_token,
        db_path=db,
    )

    assert not revoke_session(
        issued.session_token,
        db_path=db,
    )


def test_unknown_session_revocation(db):

    assert not revoke_session(
        generate_token(),
        db_path=db,
    )


def test_invalid_session_revocation(db):

    assert not revoke_session(
        "invalid-token",
        db_path=db,
    )


def test_revoke_all_user_sessions(
    db, user, issued, password_hash,
):

    second = issue_session(
        user["id"],
        expected_password_hash=password_hash,
        db_path=db,
    )

    assert revoke_user_sessions(
        user["id"],
        db_path=db,
    ) == 2

    for token in (
        issued.session_token,
        second.session_token,
    ):

        assert authenticate_session(
            token,
            db_path=db,
        ) is None


def test_other_user_session_preserved(
    db, user, issued, password_hash,
):

    other = create_user(
        "otheruser",
        password_hash,
        db_path=db,
    )

    second = issue_session(
        other["id"],
        expected_password_hash=password_hash,
        db_path=db,
    )

    revoke_user_sessions(
        user["id"],
        db_path=db,
    )

    assert authenticate_session(
        second.session_token,
        db_path=db,
    ) is not None


# ==========================================
# ACCOUNT SECURITY CHANGES
# ==========================================

def test_password_change_revokes_session(
    db, user, issued, replacement_hash,
):

    update_password_hash(
        user["id"],
        replacement_hash,
        db_path=db,
    )

    assert authenticate_session(
        issued.session_token,
        db_path=db,
    ) is None


def test_role_change_revokes_session(
    db, user, issued,
):

    update_user_role(
        user["id"],
        "VIEWER",
        db_path=db,
    )

    assert authenticate_session(
        issued.session_token,
        db_path=db,
    ) is None


def test_account_disable_revokes_session(
    db, user, issued,
):

    set_user_active(
        user["id"],
        False,
        db_path=db,
    )

    assert authenticate_session(
        issued.session_token,
        db_path=db,
    ) is None


def test_reactivation_does_not_restore_session(
    db, user, issued,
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

    assert authenticate_session(
        issued.session_token,
        db_path=db,
    ) is None


# ==========================================
# EXPIRED SESSION CLEANUP
# ==========================================

def test_cleanup_preserves_active_session(db, issued):

    assert cleanup_sessions(db_path=db) == 0

    assert session_count(db) == 1


def test_cleanup_removes_expired_session(
    db, issued, clock,
):

    clock["now"] += 1800

    assert cleanup_sessions(db_path=db) == 1

    assert session_count(db) == 0


def test_cleanup_is_repeatable(db, issued, clock):

    clock["now"] += 1800

    assert cleanup_sessions(db_path=db) == 1

    assert cleanup_sessions(db_path=db) == 0


# ==========================================
# DATABASE PATH SAFETY
# ==========================================

@pytest.mark.parametrize(
    "invalid",
    [None, "", " ", 123, True],
)
def test_explicit_database_path_required(invalid):

    with pytest.raises(ValueError):

        cleanup_sessions(db_path=invalid)


def test_missing_database_is_not_created(tmp_path):

    missing = tmp_path / "missing.db"

    with pytest.raises(ValueError):

        cleanup_sessions(db_path=missing)

    assert not missing.exists()


def test_directory_database_path_rejected(tmp_path):

    with pytest.raises(ValueError):

        cleanup_sessions(db_path=tmp_path)


# ==========================================
# SAFE OUTPUT AND DATABASE INTEGRITY
# ==========================================

def test_service_does_not_print_credentials(
    db, issued, capsys,
):

    authenticate_session(
        issued.session_token,
        db_path=db,
    )

    captured = capsys.readouterr()

    assert captured.out == ""

    assert captured.err == ""


def test_database_integrity(db, issued):

    revoke_session(
        issued.session_token,
        db_path=db,
    )

    with connection_scope(db) as connection:

        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0]

        foreign_keys = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    assert integrity == "ok"

    assert foreign_keys == []
