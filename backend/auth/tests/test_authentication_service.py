
"""
Permanent integration tests for the unified
AI-Assisted Mini SOC authentication service.

All accounts and passwords are synthetic.
All databases are isolated temporary databases.
"""

import sqlite3
import threading
import tempfile

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from backend.auth import (
    authentication_service as auth,
    crypto_guard,
    password_service,
    session_repository,
    session_service,
    user_repository,
)

from backend.auth.authentication_service import (
    AuthenticationError,
)

from backend.auth.crypto_guard import (
    CryptoCapacityError,
    CryptoConcurrencyGuard,
    crypto_operation,
)

from backend.auth.password_service import (
    PasswordServiceError,
)

from backend.auth.session_service import (
    IssuedSession,
    SessionIdentity,
)

from backend.auth.token_service import (
    generate_token,
    hash_token,
)

from backend.database.auth_migration import (
    initialize_auth_schema,
)


# ==========================================
# TEST CONSTANTS
# ==========================================

PASSWORD = "Synthetic authentication integration password"

WRONG_PASSWORD = "Incorrect synthetic password"

NEW_PASSWORD = "Synthetic replacement integration password"

NOW = 1800000000

GENERIC_ERROR = "Invalid username or password."


# ==========================================
# FIXTURES
# ==========================================

@pytest.fixture(scope="module")
def password_hash():

    return password_service.hash_password(
        PASSWORD
    )


@pytest.fixture(scope="module")
def replacement_hash():

    return password_service.hash_password(
        NEW_PASSWORD
    )


@pytest.fixture(scope="module", autouse=True)
def initialize_dummy_hash():

    auth.initialize_authentication_service()


@pytest.fixture
def database():

    with tempfile.TemporaryDirectory() as directory:

        root = Path(directory)

        path = root / "authentication.db"

        path.touch()

        initialize_auth_schema(path)

        yield path

    assert not root.exists()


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
def user(database, password_hash):

    return user_repository.create_user(
        "TestAnalyst",
        password_hash,
        db_path=database,
        role="ANALYST",
    )


@pytest.fixture
def issued(database, user, clock):

    return auth.login(
        "testanalyst",
        PASSWORD,
        db_path=database,
    )


@pytest.fixture
def guard(monkeypatch):

    instance = CryptoConcurrencyGuard(
        max_concurrent=2,
        acquire_timeout=0,
    )

    monkeypatch.setattr(
        crypto_guard,
        "_DEFAULT_CRYPTO_GUARD",
        instance,
    )

    return instance


# ==========================================
# HELPERS
# ==========================================

def count_sessions(database):

    with closing(
        sqlite3.connect(database)
    ) as connection:

        return connection.execute(
            "SELECT COUNT(*) FROM auth_sessions"
        ).fetchone()[0]


def reject_login(database, username, password):

    with pytest.raises(AuthenticationError) as error:

        auth.login(
            username,
            password,
            db_path=database,
        )

    assert str(error.value) == GENERIC_ERROR


# ==========================================
# CONFIGURATION AND INITIALIZATION
# ==========================================

def test_authentication_configuration():

    assert auth.get_authentication_configuration() == {
        "password_algorithm": "argon2id",
        "generic_credential_errors": True,
        "dummy_password_verification": True,
        "active_account_required": True,
        "automatic_password_rehash": False,
        "server_side_sessions": True,
        "explicit_database_required": True,
    }


def test_dummy_hash_is_valid():

    value = auth._DUMMY_PASSWORD_HASH

    assert value is not None

    assert (
        password_service.validate_encoded_hash(value)
        == value
    )


def test_initialization_is_idempotent():

    previous = auth._DUMMY_PASSWORD_HASH

    for _ in range(5):

        auth.initialize_authentication_service()

    assert auth._DUMMY_PASSWORD_HASH == previous


def test_concurrent_initialization_once(
    monkeypatch,
    password_hash,
):

    monkeypatch.setattr(
        auth,
        "_DUMMY_PASSWORD_HASH",
        None,
    )

    lock = threading.Lock()

    calls = []

    def fake_hash(password):

        with lock:

            calls.append(password)

        return password_hash

    monkeypatch.setattr(
        password_service,
        "hash_password",
        fake_hash,
    )

    with ThreadPoolExecutor(max_workers=8) as executor:

        futures = [
            executor.submit(
                auth.initialize_authentication_service
            )
            for _ in range(16)
        ]

        for future in futures:

            future.result(timeout=10)

    assert len(calls) == 1

    assert auth._DUMMY_PASSWORD_HASH == password_hash


def test_initialization_recovers_after_failure(
    monkeypatch,
    password_hash,
):

    monkeypatch.setattr(
        auth,
        "_DUMMY_PASSWORD_HASH",
        None,
    )

    def failing_hash(password):

        raise CryptoCapacityError(
            "Authentication processing is temporarily busy."
        )

    monkeypatch.setattr(
        password_service,
        "hash_password",
        failing_hash,
    )

    with pytest.raises(CryptoCapacityError):

        auth.initialize_authentication_service()

    assert auth._DUMMY_PASSWORD_HASH is None

    monkeypatch.setattr(
        password_service,
        "hash_password",
        lambda password: password_hash,
    )

    auth.initialize_authentication_service()

    assert auth._DUMMY_PASSWORD_HASH == password_hash


# ==========================================
# SUCCESSFUL AUTHENTICATION
# ==========================================

def test_valid_credentials_issue_session(
    database,
    user,
    clock,
):

    result = auth.login(
        "testanalyst",
        PASSWORD,
        db_path=database,
    )

    assert isinstance(result, IssuedSession)

    assert result.user_id == user["id"]

    assert result.created_at == NOW

    assert result.expires_at == NOW + 28800

    assert count_sessions(database) == 1


@pytest.mark.parametrize(
    "username",
    [
        "testanalyst",
        "TestAnalyst",
        "TESTANALYST",
        "TeStAnAlYsT",
    ],
)
def test_case_insensitive_login(
    database,
    user,
    username,
):

    result = auth.login(
        username,
        PASSWORD,
        db_path=database,
    )

    assert result.user_id == user["id"]


@pytest.mark.parametrize(
    "role",
    ["ADMIN", "ANALYST", "VIEWER"],
)
def test_all_supported_roles(
    database,
    password_hash,
    role,
):

    user_repository.create_user(
        "roleuser",
        password_hash,
        db_path=database,
        role=role,
    )

    result = auth.login(
        "roleuser",
        PASSWORD,
        db_path=database,
    )

    identity = auth.get_current_user(
        result.session_token,
        db_path=database,
    )

    assert identity["role"] == role


def test_independent_session_and_csrf_tokens(issued):

    assert len(issued.session_token) == 43

    assert len(issued.csrf_token) == 43

    assert issued.session_token != issued.csrf_token


def test_repeated_login_creates_independent_sessions(
    database,
    issued,
):

    second = auth.login(
        "testanalyst",
        PASSWORD,
        db_path=database,
    )

    assert second.session_id != issued.session_id

    assert second.session_token != issued.session_token

    assert second.csrf_token != issued.csrf_token

    assert count_sessions(database) == 2


# ==========================================
# INVALID CREDENTIALS
# ==========================================

@pytest.mark.parametrize(
    "username",
    [
        None,
        "",
        "ab",
        "A" * 65,
        "invalid user",
        "user/name",
        "user\\name",
        "user\x00name",
        123,
        True,
        [],
        {},
        " user ",
        "user@example.com",
    ],
)
def test_invalid_username(
    database,
    username,
):

    reject_login(
        database,
        username,
        PASSWORD,
    )

    assert count_sessions(database) == 0


@pytest.mark.parametrize(
    "password",
    [
        None,
        "",
        123,
        True,
        [],
        {},
        "A" * 129,
        "password\x00value",
        "\ud800",
        "\U0001f600" * 129,
    ],
)
def test_invalid_password(
    database,
    user,
    password,
):

    reject_login(
        database,
        "testanalyst",
        password,
    )

    assert count_sessions(database) == 0


def test_incorrect_password(database, user):

    reject_login(
        database,
        "testanalyst",
        WRONG_PASSWORD,
    )

    assert count_sessions(database) == 0


def test_unknown_account(database):

    reject_login(
        database,
        "unknownuser",
        PASSWORD,
    )

    assert count_sessions(database) == 0


@pytest.mark.parametrize(
    "password",
    [PASSWORD, WRONG_PASSWORD],
)
def test_disabled_account(
    database,
    user,
    password,
):

    user_repository.set_user_active(
        user["id"],
        False,
        db_path=database,
    )

    reject_login(
        database,
        "testanalyst",
        password,
    )

    assert count_sessions(database) == 0


# ==========================================
# USER ENUMERATION MITIGATION
# ==========================================

def test_unknown_user_performs_dummy_verification(
    database,
    monkeypatch,
):

    calls = []

    def verify(password, encoded_hash):

        calls.append((password, encoded_hash))

        return False

    monkeypatch.setattr(
        password_service,
        "verify_password",
        verify,
    )

    reject_login(
        database,
        "unknownuser",
        PASSWORD,
    )

    assert calls == [
        (PASSWORD, auth._DUMMY_PASSWORD_HASH)
    ]


def test_dummy_verification_success_cannot_login(
    database,
    monkeypatch,
):

    monkeypatch.setattr(
        password_service,
        "verify_password",
        lambda password, encoded_hash: True,
    )

    reject_login(
        database,
        "unknownuser",
        PASSWORD,
    )

    assert count_sessions(database) == 0


def test_known_user_verifies_stored_hash(
    database,
    user,
    password_hash,
    monkeypatch,
):

    calls = []

    def verify(password, encoded_hash):

        calls.append((password, encoded_hash))

        return False

    monkeypatch.setattr(
        password_service,
        "verify_password",
        verify,
    )

    reject_login(
        database,
        "testanalyst",
        WRONG_PASSWORD,
    )

    assert calls == [
        (WRONG_PASSWORD, password_hash)
    ]


def test_disabled_user_still_verifies_password(
    database,
    user,
    password_hash,
    monkeypatch,
):

    user_repository.set_user_active(
        user["id"],
        False,
        db_path=database,
    )

    calls = []

    def verify(password, encoded_hash):

        calls.append((password, encoded_hash))

        return True

    monkeypatch.setattr(
        password_service,
        "verify_password",
        verify,
    )

    reject_login(
        database,
        "testanalyst",
        PASSWORD,
    )

    assert calls == [(PASSWORD, password_hash)]

    assert count_sessions(database) == 0


def test_invalid_input_skips_password_verification(
    database,
    monkeypatch,
):

    def unexpected_verify(*args, **kwargs):

        pytest.fail(
            "Invalid input reached password verification."
        )

    monkeypatch.setattr(
        password_service,
        "verify_password",
        unexpected_verify,
    )

    reject_login(database, "", PASSWORD)

    reject_login(database, "validuser", "")


# ==========================================
# SESSION AUTHENTICATION
# ==========================================

def test_authenticate_returns_internal_identity(
    database,
    issued,
):

    identity = auth.authenticate(
        issued.session_token,
        db_path=database,
    )

    assert isinstance(identity, SessionIdentity)

    assert identity.session_id == issued.session_id

    assert identity.user_id == issued.user_id

    assert identity.username == "testanalyst"

    assert identity.role == "ANALYST"


def test_public_identity_allowlist(
    database,
    issued,
):

    result = auth.get_current_user(
        issued.session_token,
        db_path=database,
    )

    assert set(result) == {
        "user_id",
        "username",
        "role",
        "expires_at",
    }

    assert result["user_id"] == issued.user_id


@pytest.mark.parametrize(
    "token",
    [
        None,
        "",
        "invalid",
        "A" * 42,
        "A" * 44,
        "!" * 43,
        123,
        True,
        [],
        {},
    ],
)
def test_invalid_session_token(database, token):

    assert auth.authenticate(
        token,
        db_path=database,
    ) is None

    assert auth.get_current_user(
        token,
        db_path=database,
    ) is None


def test_unknown_session_token(database):

    assert auth.authenticate(
        generate_token(),
        db_path=database,
    ) is None


def test_csrf_token_cannot_authenticate(
    database,
    issued,
):

    assert auth.authenticate(
        issued.csrf_token,
        db_path=database,
    ) is None


def test_authenticate_does_not_touch_by_default(
    database,
    issued,
    clock,
):

    clock["now"] += 100

    identity = auth.authenticate(
        issued.session_token,
        db_path=database,
    )

    assert identity.last_seen_at == NOW


def test_public_identity_does_not_touch_by_default(
    database,
    issued,
    clock,
):

    clock["now"] += 100

    assert auth.get_current_user(
        issued.session_token,
        db_path=database,
    ) is not None

    identity = auth.authenticate(
        issued.session_token,
        db_path=database,
    )

    assert identity.last_seen_at == NOW


def test_explicit_touch_updates_activity(
    database,
    issued,
    clock,
):

    clock["now"] += 100

    identity = auth.authenticate(
        issued.session_token,
        db_path=database,
        touch=True,
    )

    assert identity.last_seen_at == NOW + 100


def test_idle_expiration(
    database,
    issued,
    clock,
):

    clock["now"] += 1800

    assert auth.authenticate(
        issued.session_token,
        db_path=database,
        touch=True,
    ) is None


def test_absolute_expiration(
    database,
    issued,
    clock,
):

    for _ in range(28):

        clock["now"] += 1000

        assert auth.authenticate(
            issued.session_token,
            db_path=database,
            touch=True,
        ) is not None

    clock["now"] = NOW + 28800

    assert auth.authenticate(
        issued.session_token,
        db_path=database,
        touch=True,
    ) is None


# ==========================================
# LOGOUT AND REVOCATION
# ==========================================

def test_logout_revokes_session(
    database,
    issued,
):

    assert auth.logout(
        issued.session_token,
        db_path=database,
    )

    assert auth.authenticate(
        issued.session_token,
        db_path=database,
    ) is None


def test_repeated_logout(
    database,
    issued,
):

    assert auth.logout(
        issued.session_token,
        db_path=database,
    )

    assert not auth.logout(
        issued.session_token,
        db_path=database,
    )


@pytest.mark.parametrize(
    "token",
    [None, "", "invalid", 123, True, [], {}],
)
def test_invalid_logout_token(
    database,
    token,
):

    assert not auth.logout(
        token,
        db_path=database,
    )


def test_unknown_logout_token(database):

    assert not auth.logout(
        generate_token(),
        db_path=database,
    )


def test_logout_does_not_revoke_other_sessions(
    database,
    issued,
):

    second = auth.login(
        "testanalyst",
        PASSWORD,
        db_path=database,
    )

    assert auth.logout(
        issued.session_token,
        db_path=database,
    )

    assert auth.authenticate(
        second.session_token,
        db_path=database,
    ) is not None


def test_csrf_token_cannot_revoke_session(
    database,
    issued,
):

    assert not auth.logout(
        issued.csrf_token,
        db_path=database,
    )

    assert auth.authenticate(
        issued.session_token,
        db_path=database,
    ) is not None


# ==========================================
# ACCOUNT STATE CHANGES
# ==========================================

def test_password_change_revokes_sessions(
    database,
    user,
    issued,
    replacement_hash,
):

    user_repository.update_password_hash(
        user["id"],
        replacement_hash,
        db_path=database,
    )

    assert auth.authenticate(
        issued.session_token,
        db_path=database,
    ) is None

    reject_login(
        database,
        "testanalyst",
        PASSWORD,
    )

    result = auth.login(
        "testanalyst",
        NEW_PASSWORD,
        db_path=database,
    )

    assert result.user_id == user["id"]


def test_role_change_revokes_sessions(
    database,
    user,
    issued,
):

    user_repository.update_user_role(
        user["id"],
        "ADMIN",
        db_path=database,
    )

    assert auth.authenticate(
        issued.session_token,
        db_path=database,
    ) is None

    result = auth.login(
        "testanalyst",
        PASSWORD,
        db_path=database,
    )

    assert auth.get_current_user(
        result.session_token,
        db_path=database,
    )["role"] == "ADMIN"


def test_disabled_account_revokes_sessions(
    database,
    user,
    issued,
):

    user_repository.set_user_active(
        user["id"],
        False,
        db_path=database,
    )

    assert auth.authenticate(
        issued.session_token,
        db_path=database,
    ) is None

    reject_login(
        database,
        "testanalyst",
        PASSWORD,
    )


def test_reactivation_does_not_restore_old_sessions(
    database,
    user,
    issued,
):

    user_repository.set_user_active(
        user["id"],
        False,
        db_path=database,
    )

    user_repository.set_user_active(
        user["id"],
        True,
        db_path=database,
    )

    assert auth.authenticate(
        issued.session_token,
        db_path=database,
    ) is None

    result = auth.login(
        "testanalyst",
        PASSWORD,
        db_path=database,
    )

    assert result.user_id == user["id"]


# ==========================================
# STALE CREDENTIAL RACE CONDITIONS
# ==========================================

def test_password_changed_during_verification(
    database,
    user,
    replacement_hash,
    monkeypatch,
):

    original_verify = password_service.verify_password

    def verify(password, encoded_hash):

        result = original_verify(
            password,
            encoded_hash,
        )

        user_repository.update_password_hash(
            user["id"],
            replacement_hash,
            db_path=database,
        )

        return result

    monkeypatch.setattr(
        password_service,
        "verify_password",
        verify,
    )

    reject_login(
        database,
        "testanalyst",
        PASSWORD,
    )

    assert count_sessions(database) == 0


def test_account_disabled_during_verification(
    database,
    user,
    monkeypatch,
):

    original_verify = password_service.verify_password

    def verify(password, encoded_hash):

        result = original_verify(
            password,
            encoded_hash,
        )

        user_repository.set_user_active(
            user["id"],
            False,
            db_path=database,
        )

        return result

    monkeypatch.setattr(
        password_service,
        "verify_password",
        verify,
    )

    reject_login(
        database,
        "testanalyst",
        PASSWORD,
    )

    assert count_sessions(database) == 0


def test_account_deleted_during_verification(
    database,
    user,
    monkeypatch,
):

    original_verify = password_service.verify_password

    def verify(password, encoded_hash):

        result = original_verify(
            password,
            encoded_hash,
        )

        with closing(
            sqlite3.connect(database)
        ) as connection:

            connection.execute(
                "DELETE FROM users WHERE id = ?",
                (user["id"],),
            )

            connection.commit()

        return result

    monkeypatch.setattr(
        password_service,
        "verify_password",
        verify,
    )

    reject_login(
        database,
        "testanalyst",
        PASSWORD,
    )

    assert count_sessions(database) == 0


# ==========================================
# OPERATIONAL FAILURE HANDLING
# ==========================================

@pytest.mark.parametrize(
    "username",
    ["testanalyst", "unknownuser"],
)
def test_crypto_capacity_error_propagates(
    database,
    user,
    guard,
    username,
):

    with crypto_operation():

        with crypto_operation():

            with pytest.raises(CryptoCapacityError):

                auth.login(
                    username,
                    PASSWORD,
                    db_path=database,
                )

    assert count_sessions(database) == 0


def test_login_recovers_after_capacity_release(
    database,
    user,
    guard,
):

    with crypto_operation():

        with crypto_operation():

            with pytest.raises(CryptoCapacityError):

                auth.login(
                    "testanalyst",
                    PASSWORD,
                    db_path=database,
                )

    result = auth.login(
        "testanalyst",
        PASSWORD,
        db_path=database,
    )

    assert result.user_id == user["id"]


def test_password_service_failure_propagates(
    database,
    user,
    monkeypatch,
):

    def fail(*args, **kwargs):

        raise PasswordServiceError(
            "Password verification failed."
        )

    monkeypatch.setattr(
        password_service,
        "verify_password",
        fail,
    )

    with pytest.raises(PasswordServiceError):

        auth.login(
            "testanalyst",
            PASSWORD,
            db_path=database,
        )

    assert count_sessions(database) == 0


def test_database_failure_propagates(
    database,
    monkeypatch,
):

    def fail(*args, **kwargs):

        raise sqlite3.OperationalError(
            "Synthetic database failure."
        )

    monkeypatch.setattr(
        user_repository,
        "get_user_credentials",
        fail,
    )

    with pytest.raises(sqlite3.OperationalError):

        auth.login(
            "testanalyst",
            PASSWORD,
            db_path=database,
        )


def test_unexpected_session_error_propagates(
    database,
    user,
    monkeypatch,
):

    def fail(*args, **kwargs):

        raise ValueError(
            "Synthetic session failure."
        )

    monkeypatch.setattr(
        session_service,
        "issue_session",
        fail,
    )

    with pytest.raises(
        ValueError,
        match="Synthetic session failure",
    ):

        auth.login(
            "testanalyst",
            PASSWORD,
            db_path=database,
        )

    assert count_sessions(database) == 0


# ==========================================
# CONCURRENT AUTHENTICATION
# ==========================================

def test_concurrent_valid_logins(
    database,
    user,
    monkeypatch,
):

    monkeypatch.setattr(
        crypto_guard,
        "_DEFAULT_CRYPTO_GUARD",
        CryptoConcurrencyGuard(
            max_concurrent=2,
            acquire_timeout=10,
        ),
    )

    def worker():

        return auth.login(
            "testanalyst",
            PASSWORD,
            db_path=database,
        )

    with ThreadPoolExecutor(max_workers=6) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(6)
        ]

        results = [
            future.result(timeout=20)
            for future in futures
        ]

    assert count_sessions(database) == 6

    assert len({
        result.session_token
        for result in results
    }) == 6

    assert len({
        result.csrf_token
        for result in results
    }) == 6

    for result in results:

        assert result.user_id == user["id"]

        assert auth.authenticate(
            result.session_token,
            db_path=database,
        ) is not None


def test_concurrent_mixed_login_attempts(
    database,
    user,
    monkeypatch,
):

    monkeypatch.setattr(
        crypto_guard,
        "_DEFAULT_CRYPTO_GUARD",
        CryptoConcurrencyGuard(
            max_concurrent=2,
            acquire_timeout=10,
        ),
    )

    attempts = [
        ("testanalyst", PASSWORD),
        ("testanalyst", WRONG_PASSWORD),
        ("unknownuser", PASSWORD),
        ("testanalyst", PASSWORD),
        ("unknownuser", WRONG_PASSWORD),
        ("testanalyst", WRONG_PASSWORD),
    ]

    def worker(username, password):

        try:

            return auth.login(
                username,
                password,
                db_path=database,
            )

        except AuthenticationError:

            return None

    with ThreadPoolExecutor(max_workers=6) as executor:

        futures = [
            executor.submit(worker, *attempt)
            for attempt in attempts
        ]

        results = [
            future.result(timeout=20)
            for future in futures
        ]

    assert [
        result is not None
        for result in results
    ] == [
        True, False, False,
        True, False, False,
    ]

    assert count_sessions(database) == 2


# ==========================================
# DATABASE PATH SAFETY
# ==========================================

@pytest.mark.parametrize(
    "path",
    [None, "", "   ", 123, True, [], {}],
)
def test_invalid_database_path(path):

    with pytest.raises(ValueError):

        auth.login(
            "testanalyst",
            PASSWORD,
            db_path=path,
        )


def test_missing_database_is_not_created(tmp_path):

    missing = tmp_path / "missing.db"

    with pytest.raises(ValueError):

        auth.login(
            "testanalyst",
            PASSWORD,
            db_path=missing,
        )

    assert not missing.exists()


def test_directory_is_not_database(tmp_path):

    with pytest.raises(ValueError):

        auth.login(
            "testanalyst",
            PASSWORD,
            db_path=tmp_path,
        )


def test_string_database_path(database, user):

    result = auth.login(
        "testanalyst",
        PASSWORD,
        db_path=str(database),
    )

    assert result.user_id == user["id"]


# ==========================================
# SENSITIVE DATA PROTECTION
# ==========================================

def test_database_contains_only_token_digests(
    database,
    issued,
):

    with closing(
        sqlite3.connect(database)
    ) as connection:

        row = connection.execute(
            """
            SELECT token_hash, csrf_token_hash
            FROM auth_sessions
            WHERE id = ?
            """,
            (issued.session_id,),
        ).fetchone()

    assert row == (
        hash_token(issued.session_token),
        hash_token(issued.csrf_token),
    )


def test_issued_session_repr_excludes_tokens(issued):

    output = repr(issued)

    assert issued.session_token not in output

    assert issued.csrf_token not in output


def test_generic_error_excludes_credentials(
    database,
    user,
):

    with pytest.raises(AuthenticationError) as error:

        auth.login(
            "testanalyst",
            WRONG_PASSWORD,
            db_path=database,
        )

    assert "testanalyst" not in str(error.value)

    assert WRONG_PASSWORD not in str(error.value)

    assert str(error.value) == GENERIC_ERROR


def test_authentication_does_not_print_credentials(
    database,
    user,
    capsys,
):

    result = auth.login(
        "testanalyst",
        PASSWORD,
        db_path=database,
    )

    reject_login(
        database,
        "testanalyst",
        WRONG_PASSWORD,
    )

    auth.logout(
        result.session_token,
        db_path=database,
    )

    captured = capsys.readouterr()

    assert captured.out == ""

    assert captured.err == ""


def test_database_integrity_after_authentication(
    database,
    issued,
):

    auth.logout(
        issued.session_token,
        db_path=database,
    )

    with closing(
        sqlite3.connect(database)
    ) as connection:

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []
