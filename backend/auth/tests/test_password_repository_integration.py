
"""
Password service and authentication repository
integration tests.

All credentials are synthetic.
All database operations use temporary databases.
"""

import hashlib
import sqlite3

import pytest

from argon2 import PasswordHasher
from argon2.low_level import Type

from backend.auth import user_repository

from backend.auth.password_service import (
    hash_password,
    verify_password,
    needs_rehash,
)

from backend.auth.user_repository import (
    validate_password_hash,
    create_user,
    get_user_by_id,
    get_user_by_username,
    get_user_credentials,
    list_users,
    update_password_hash,
)

from backend.auth.session_repository import (
    create_session,
    get_active_session,
)

from backend.database.connection import (
    connection_scope,
)

from backend.database.auth_migration import (
    initialize_auth_schema,
)


PASSWORD_A = "Synthetic integration password A"
PASSWORD_B = "Synthetic integration password B"


# ==========================================
# FIXTURES
# ==========================================

@pytest.fixture(scope="module")
def hash_a():
    return hash_password(PASSWORD_A)


@pytest.fixture(scope="module")
def hash_b():
    return hash_password(PASSWORD_B)


@pytest.fixture
def db(tmp_path):

    path = tmp_path / "password-integration.db"

    with sqlite3.connect(path):
        pass

    initialize_auth_schema(path)

    return path


@pytest.fixture
def user(db, hash_a):

    return create_user(
        "integrationuser",
        hash_a,
        db_path=db,
        role="ANALYST",
    )


def digest(value):

    return hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()


@pytest.fixture
def session(db, user, hash_a):

    token_hash = digest(
        "synthetic-session-token"
    )

    result = create_session(
        user["id"],
        token_hash,
        digest("synthetic-csrf-token"),
        db_path=db,
        expected_password_hash=hash_a,
    )

    return {
        **result,
        "token_hash": token_hash,
    }


# ==========================================
# INVALID HASH FIXTURES
# ==========================================

@pytest.fixture(
    params=[
        "plaintext",
        "placeholder",
        "empty",
        "none",
        "bytes",
        "integer",
        "oversized",
        "wrong_algorithm",
        "wrong_version",
        "excessive_memory",
        "excessive_iterations",
        "excessive_parallelism",
        "invalid_base64",
        "null_suffix",
        "whitespace_suffix",
    ]
)
def invalid_hash(request, hash_a):

    values = {
        "plaintext": PASSWORD_A,

        "placeholder": (
            "$argon2id$invalid-placeholder"
        ),

        "empty": "",
        "none": None,
        "bytes": b"invalid-hash",
        "integer": 123,

        "oversized": (
            "$argon2id$" + "x" * 1024
        ),

        "wrong_algorithm": hash_a.replace(
            "argon2id",
            "argon2i",
            1,
        ),

        "wrong_version": hash_a.replace(
            "v=19",
            "v=16",
            1,
        ),

        "excessive_memory": hash_a.replace(
            "m=65536",
            "m=999999999",
            1,
        ),

        "excessive_iterations": hash_a.replace(
            "t=3",
            "t=999999999",
            1,
        ),

        "excessive_parallelism": hash_a.replace(
            "p=4",
            "p=999999999",
            1,
        ),

        "invalid_base64": hash_a + "!",
        "null_suffix": hash_a + "\x00",
        "whitespace_suffix": hash_a + " ",
    }

    return values[request.param]


# ==========================================
# REPOSITORY VALIDATION
# ==========================================

def test_valid_hash_accepted(hash_a):

    assert (
        validate_password_hash(hash_a)
        == hash_a
    )


def test_invalid_hash_rejected(invalid_hash):

    with pytest.raises(ValueError) as error:

        validate_password_hash(invalid_hash)

    assert str(error.value) == (
        "Invalid password hash."
    )


def test_validation_uses_central_service(
    hash_a,
    monkeypatch,
):

    calls = []

    def validator(value):

        calls.append(value)

        return value

    monkeypatch.setattr(
        user_repository,
        "validate_encoded_hash",
        validator,
    )

    assert validate_password_hash(hash_a) == hash_a

    assert calls == [hash_a]


# ==========================================
# USER CREATION
# ==========================================

def test_create_user_with_real_hash(
    db,
    hash_a,
):

    result = create_user(
        "validuser",
        hash_a,
        db_path=db,
    )

    credentials = get_user_credentials(
        "validuser",
        db_path=db,
    )

    assert result["username"] == "validuser"

    assert credentials["password_hash"] == hash_a

    assert verify_password(
        PASSWORD_A,
        credentials["password_hash"],
    )


def test_invalid_hash_cannot_create_user(
    db,
    invalid_hash,
):

    with pytest.raises(ValueError):

        create_user(
            "invaliduser",
            invalid_hash,
            db_path=db,
        )

    assert list_users(db_path=db) == []


def test_invalid_creation_never_opens_database(
    db,
    monkeypatch,
):

    def forbidden_connection(*args, **kwargs):

        pytest.fail(
            "Invalid hash reached database layer."
        )

    monkeypatch.setattr(
        user_repository,
        "connection_scope",
        forbidden_connection,
    )

    with pytest.raises(ValueError):

        create_user(
            "invaliduser",
            "$argon2id$placeholder",
            db_path=db,
        )


# ==========================================
# PASSWORD CONFIDENTIALITY
# ==========================================

def test_creation_response_excludes_hash(user):

    assert "password_hash" not in user


def test_lookup_by_id_excludes_hash(
    db,
    user,
):

    result = get_user_by_id(
        user["id"],
        db_path=db,
    )

    assert "password_hash" not in result


def test_lookup_by_username_excludes_hash(
    db,
    user,
):

    result = get_user_by_username(
        user["username"],
        db_path=db,
    )

    assert "password_hash" not in result


def test_listing_excludes_hash(
    db,
    user,
):

    records = list_users(db_path=db)

    assert len(records) == 1

    assert all(
        "password_hash" not in record
        for record in records
    )


def test_plaintext_not_stored(
    db,
    user,
    hash_a,
):

    with connection_scope(db) as connection:

        stored_hash = connection.execute(
            """
            SELECT password_hash
            FROM users
            WHERE id = ?
            """,
            (user["id"],),
        ).fetchone()[0]

    assert stored_hash == hash_a
    assert PASSWORD_A not in stored_hash


# ==========================================
# PASSWORD UPDATES
# ==========================================

def test_valid_password_update(
    db,
    user,
    hash_b,
):

    assert update_password_hash(
        user["id"],
        hash_b,
        db_path=db,
    )

    credentials = get_user_credentials(
        user["username"],
        db_path=db,
    )

    assert credentials["password_hash"] == hash_b

    assert verify_password(
        PASSWORD_B,
        credentials["password_hash"],
    )

    assert not verify_password(
        PASSWORD_A,
        credentials["password_hash"],
    )


def test_invalid_update_preserves_credentials(
    db,
    user,
    hash_a,
    invalid_hash,
):

    before = get_user_by_id(
        user["id"],
        db_path=db,
    )

    with pytest.raises(ValueError):

        update_password_hash(
            user["id"],
            invalid_hash,
            db_path=db,
        )

    credentials = get_user_credentials(
        user["username"],
        db_path=db,
    )

    after = get_user_by_id(
        user["id"],
        db_path=db,
    )

    assert credentials["password_hash"] == hash_a

    assert before == after


def test_invalid_update_never_opens_database(
    db,
    user,
    monkeypatch,
):

    def forbidden_connection(*args, **kwargs):

        pytest.fail(
            "Invalid update reached database layer."
        )

    monkeypatch.setattr(
        user_repository,
        "connection_scope",
        forbidden_connection,
    )

    with pytest.raises(ValueError):

        update_password_hash(
            user["id"],
            "$argon2id$placeholder",
            db_path=db,
        )


def test_unknown_user_update(
    db,
    hash_b,
):

    assert not update_password_hash(
        999,
        hash_b,
        db_path=db,
    )


# ==========================================
# SESSION SECURITY
# ==========================================

def test_password_update_revokes_session(
    db,
    user,
    session,
    hash_b,
):

    assert get_active_session(
        session["token_hash"],
        db_path=db,
    ) is not None

    assert update_password_hash(
        user["id"],
        hash_b,
        db_path=db,
    )

    assert get_active_session(
        session["token_hash"],
        db_path=db,
    ) is None


def test_invalid_update_preserves_session(
    db,
    user,
    session,
    invalid_hash,
):

    with pytest.raises(ValueError):

        update_password_hash(
            user["id"],
            invalid_hash,
            db_path=db,
        )

    assert get_active_session(
        session["token_hash"],
        db_path=db,
        touch=False,
    ) is not None


def test_password_update_revokes_all_sessions(
    db,
    user,
    session,
    hash_a,
    hash_b,
):

    second_token = digest(
        "second-synthetic-session"
    )

    create_session(
        user["id"],
        second_token,
        digest("second-synthetic-csrf"),
        db_path=db,
        expected_password_hash=hash_a,
    )

    assert update_password_hash(
        user["id"],
        hash_b,
        db_path=db,
    )

    for token in (
        session["token_hash"],
        second_token,
    ):

        assert get_active_session(
            token,
            db_path=db,
        ) is None


def test_other_user_session_preserved(
    db,
    user,
    hash_a,
    hash_b,
):

    other_user = create_user(
        "anotheruser",
        hash_a,
        db_path=db,
    )

    other_token = digest(
        "other-user-session"
    )

    create_session(
        other_user["id"],
        other_token,
        digest("other-user-csrf"),
        db_path=db,
        expected_password_hash=hash_a,
    )

    update_password_hash(
        user["id"],
        hash_b,
        db_path=db,
    )

    assert get_active_session(
        other_token,
        db_path=db,
    ) is not None


def test_old_credentials_cannot_create_session(
    db,
    user,
    hash_a,
    hash_b,
):

    update_password_hash(
        user["id"],
        hash_b,
        db_path=db,
    )

    with pytest.raises(ValueError):

        create_session(
            user["id"],
            digest("stale-credential-token"),
            digest("stale-credential-csrf"),
            db_path=db,
            expected_password_hash=hash_a,
        )


# ==========================================
# TRANSACTION ATOMICITY
# ==========================================

def test_failed_revocation_rolls_back_password(
    db,
    user,
    session,
    hash_a,
    hash_b,
    monkeypatch,
):

    original_revoke = (
        user_repository._revoke_user_sessions
    )

    def failing_revocation(
        connection,
        user_id,
        now,
    ):

        original_revoke(
            connection,
            user_id,
            now,
        )

        raise sqlite3.OperationalError(
            "Synthetic transaction failure."
        )

    monkeypatch.setattr(
        user_repository,
        "_revoke_user_sessions",
        failing_revocation,
    )

    before = get_user_by_id(
        user["id"],
        db_path=db,
    )

    with pytest.raises(sqlite3.OperationalError):

        update_password_hash(
            user["id"],
            hash_b,
            db_path=db,
        )

    credentials = get_user_credentials(
        user["username"],
        db_path=db,
    )

    assert credentials["password_hash"] == hash_a

    assert get_user_by_id(
        user["id"],
        db_path=db,
    ) == before

    assert get_active_session(
        session["token_hash"],
        db_path=db,
        touch=False,
    ) is not None


# ==========================================
# LEGACY HASH COMPATIBILITY
# ==========================================

def test_supported_legacy_hash_can_be_stored(db):

    legacy_hasher = PasswordHasher(
        time_cost=2,
        memory_cost=19456,
        parallelism=1,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )

    legacy_hash = legacy_hasher.hash(
        PASSWORD_A
    )

    result = create_user(
        "legacyuser",
        legacy_hash,
        db_path=db,
    )

    credentials = get_user_credentials(
        result["username"],
        db_path=db,
    )

    assert verify_password(
        PASSWORD_A,
        credentials["password_hash"],
    )

    assert needs_rehash(
        credentials["password_hash"]
    )


# ==========================================
# SAFE ERROR HANDLING
# ==========================================

def test_validation_error_excludes_credentials():

    sensitive_value = (
        "Synthetic-sensitive-password-value"
    )

    with pytest.raises(ValueError) as error:

        validate_password_hash(
            sensitive_value
        )

    assert sensitive_value not in str(
        error.value
    )


def test_repository_does_not_print_credentials(
    db,
    hash_a,
    capsys,
):

    create_user(
        "silentuser",
        hash_a,
        db_path=db,
    )

    captured = capsys.readouterr()

    assert captured.out == ""
    assert captured.err == ""


# ==========================================
# DATABASE INTEGRITY
# ==========================================

def test_database_integrity_after_password_update(
    db,
    user,
    session,
    hash_b,
):

    update_password_hash(
        user["id"],
        hash_b,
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
