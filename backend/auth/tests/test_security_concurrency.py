
"""
Integrated authentication security and concurrency
regression tests for AI-Assisted Mini SOC.

All credentials and databases are synthetic.

These tests exercise the combined behavior of:
- Argon2id password verification
- Cryptographic concurrency protection
- Authentication repositories
- Secure session management
- Session-bound CSRF protection
- SQLite transaction integrity
"""

import sqlite3
import tempfile
import threading

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest

from backend.auth import (
    authentication_service as auth,
    crypto_guard,
    csrf_service as csrf,
    password_service,
    session_repository,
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

from backend.auth.csrf_service import (
    CsrfProtectionError,
)

from backend.auth.token_service import hash_token

from backend.database.auth_migration import (
    initialize_auth_schema,
)


# ==========================================
# TEST CONFIGURATION
# ==========================================

PASSWORD = "Synthetic security regression password"

NEW_PASSWORD = "Synthetic replacement security password"

WRONG_PASSWORD = "Incorrect synthetic security password"

ORIGIN = "http://localhost:5173"

TRUSTED_ORIGINS = frozenset({ORIGIN})

NOW = 1800000000

WORKER_TIMEOUT = 30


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
def initialize_authentication():

    auth.initialize_authentication_service()


@pytest.fixture
def database():

    with tempfile.TemporaryDirectory() as directory:

        root = Path(directory)

        path = root / "security-regression.db"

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
def users(database, password_hash):

    accounts = {}

    for username, role in (
        ("securityadmin", "ADMIN"),
        ("securityanalyst", "ANALYST"),
        ("securityviewer", "VIEWER"),
    ):

        accounts[username] = (
            user_repository.create_user(
                username,
                password_hash,
                db_path=database,
                role=role,
            )
        )

    return accounts


@pytest.fixture
def concurrent_guard(monkeypatch):

    guard = CryptoConcurrencyGuard(
        max_concurrent=2,
        acquire_timeout=10,
    )

    monkeypatch.setattr(
        crypto_guard,
        "_DEFAULT_CRYPTO_GUARD",
        guard,
    )

    return guard


# ==========================================
# HELPERS
# ==========================================

def parallel(function, items, workers=6):

    with ThreadPoolExecutor(
        max_workers=workers
    ) as executor:

        futures = [
            executor.submit(function, item)
            for item in items
        ]

        return [
            future.result(timeout=WORKER_TIMEOUT)
            for future in futures
        ]


def login(database, username, password=PASSWORD):

    return auth.login(
        username,
        password,
        db_path=database,
    )


def authenticate(database, issued, touch=False):

    return auth.authenticate(
        issued.session_token,
        db_path=database,
        touch=touch,
    )


def enforce_csrf(
    identity,
    token,
    origin=ORIGIN,
):

    csrf.enforce_session_csrf(
        "POST",
        origin=origin,
        csrf_token=token,
        identity=identity,
        trusted_origins=TRUSTED_ORIGINS,
    )


def session_count(database):

    with closing(
        sqlite3.connect(database)
    ) as connection:

        return connection.execute(
            "SELECT COUNT(*) FROM auth_sessions"
        ).fetchone()[0]


def session_snapshot(database):

    with closing(
        sqlite3.connect(database)
    ) as connection:

        return connection.execute(
            """
            SELECT *
            FROM auth_sessions
            ORDER BY id
            """
        ).fetchall()


def verify_database_integrity(database):

    with closing(
        sqlite3.connect(database)
    ) as connection:

        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"

        assert connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall() == []


# ==========================================
# SEC-INT-01
# CONCURRENT MULTI-USER AUTHENTICATION
# ==========================================

def test_concurrent_multi_user_authentication(
    database,
    users,
    concurrent_guard,
):

    usernames = list(users) * 3

    results = parallel(
        lambda username: login(
            database,
            username,
        ),
        usernames,
    )

    assert len(results) == 9

    assert session_count(database) == 9

    assert len({
        item.session_id
        for item in results
    }) == 9

    assert len({
        item.session_token
        for item in results
    }) == 9

    assert len({
        item.csrf_token
        for item in results
    }) == 9

    for username, issued in zip(
        usernames,
        results,
    ):

        identity = authenticate(
            database,
            issued,
        )

        assert identity is not None

        assert identity.user_id == (
            users[username]["id"]
        )

        assert identity.role == (
            users[username]["role"]
        )

        enforce_csrf(
            identity,
            issued.csrf_token,
        )

    verify_database_integrity(database)


# ==========================================
# SEC-INT-02
# MIXED AUTHENTICATION WORKLOAD
# ==========================================

def test_concurrent_mixed_authentication(
    database,
    users,
    password_hash,
    concurrent_guard,
):

    disabled = user_repository.create_user(
        "disabledsecurityuser",
        password_hash,
        db_path=database,
        role="VIEWER",
    )

    assert user_repository.set_user_active(
        disabled["id"],
        False,
        db_path=database,
    )

    attempts = [
        ("securityadmin", PASSWORD, True),
        ("securityanalyst", WRONG_PASSWORD, False),
        ("unknownuser", PASSWORD, False),
        ("securityviewer", PASSWORD, True),
        ("disabledsecurityuser", PASSWORD, False),
        ("securityanalyst", PASSWORD, True),
        ("securityadmin", WRONG_PASSWORD, False),
        ("unknownuser", WRONG_PASSWORD, False),
        ("securityviewer", PASSWORD, True),
    ]

    def worker(attempt):

        username, password, expected = attempt

        try:

            issued = login(
                database,
                username,
                password,
            )

        except AuthenticationError as error:

            assert str(error) == (
                "Invalid username or password."
            )

            assert not expected

            return False

        assert expected

        identity = authenticate(
            database,
            issued,
        )

        assert identity is not None

        assert identity.username == username

        enforce_csrf(
            identity,
            issued.csrf_token,
        )

        return True

    results = parallel(worker, attempts)

    assert results == [
        attempt[2]
        for attempt in attempts
    ]

    assert session_count(database) == 4

    verify_database_integrity(database)


# ==========================================
# SEC-INT-03
# SESSION AND CSRF ISOLATION
# ==========================================

def test_session_and_csrf_isolation_matrix(
    database,
    users,
    concurrent_guard,
):

    sessions = parallel(
        lambda username: login(
            database,
            username,
        ),
        list(users) * 2,
    )

    identities = [
        authenticate(database, issued)
        for issued in sessions
    ]

    assert all(
        identity is not None
        for identity in identities
    )

    all_tokens = [
        token
        for issued in sessions
        for token in (
            issued.session_token,
            issued.csrf_token,
        )
    ]

    assert len(set(all_tokens)) == 12

    for i, identity in enumerate(identities):

        for j, issued in enumerate(sessions):

            if i == j:

                enforce_csrf(
                    identity,
                    issued.csrf_token,
                )

            else:

                with pytest.raises(
                    CsrfProtectionError
                ):

                    enforce_csrf(
                        identity,
                        issued.csrf_token,
                    )

            with pytest.raises(
                CsrfProtectionError
            ):

                enforce_csrf(
                    identity,
                    issued.session_token,
                )

            assert auth.authenticate(
                issued.csrf_token,
                db_path=database,
            ) is None

    verify_database_integrity(database)


# ==========================================
# SEC-INT-04
# CONCURRENT CSRF VALIDATION
# ==========================================

def test_concurrent_csrf_validation(
    database,
    users,
    concurrent_guard,
    clock,
):

    sessions = parallel(
        lambda username: login(
            database,
            username,
        ),
        list(users),
    )

    clock["now"] += 100

    before = session_snapshot(database)

    attempts = []

    for index in range(len(sessions)):

        attempts.extend([
            (
                index,
                index,
                ORIGIN,
                True,
            ),
            (
                index,
                (index + 1) % len(sessions),
                ORIGIN,
                False,
            ),
            (
                index,
                index,
                "https://untrusted.example",
                False,
            ),
        ])

    def worker(attempt):

        session_index, token_index, origin, expected = (
            attempt
        )

        identity = authenticate(
            database,
            sessions[session_index],
            touch=False,
        )

        assert identity is not None

        try:

            enforce_csrf(
                identity,
                sessions[token_index].csrf_token,
                origin=origin,
            )

        except CsrfProtectionError:

            assert not expected

            return False

        assert expected

        return True

    results = parallel(
        worker,
        attempts * 3,
    )

    assert results.count(True) == 9

    assert results.count(False) == 18

    assert session_snapshot(database) == before

    verify_database_integrity(database)


# ==========================================
# SEC-INT-05
# CONCURRENT SESSION REVOCATION
# ==========================================

def test_concurrent_logout_is_atomic(
    database,
    users,
):

    issued = login(
        database,
        "securityanalyst",
    )

    results = parallel(
        lambda _: auth.logout(
            issued.session_token,
            db_path=database,
        ),
        range(12),
    )

    assert results.count(True) == 1

    assert results.count(False) == 11

    assert authenticate(
        database,
        issued,
    ) is None

    verify_database_integrity(database)


def test_user_revocation_preserves_other_users(
    database,
    users,
    concurrent_guard,
):

    usernames = list(users) * 2

    sessions = parallel(
        lambda username: login(
            database,
            username,
        ),
        usernames,
    )

    assert user_repository.set_user_active(
        users["securityanalyst"]["id"],
        False,
        db_path=database,
    )

    results = parallel(
        lambda issued: authenticate(
            database,
            issued,
        ),
        sessions,
    )

    for username, identity in zip(
        usernames,
        results,
    ):

        if username == "securityanalyst":

            assert identity is None

        else:

            assert identity is not None

            assert identity.username == username

    verify_database_integrity(database)


# ==========================================
# SEC-INT-06 AND SEC-INT-07
# ACCOUNT CHANGES DURING AUTHENTICATION
# ==========================================

@pytest.mark.parametrize(
    "change",
    ["password", "disable"],
)
def test_concurrent_account_change_during_login(
    database,
    users,
    replacement_hash,
    monkeypatch,
    change,
):

    account = users["securityanalyst"]

    existing = login(
        database,
        "securityanalyst",
    )

    verification_finished = threading.Event()

    allow_verification_return = threading.Event()

    original_verify = (
        password_service.verify_password
    )

    def controlled_verify(password, encoded_hash):

        result = original_verify(
            password,
            encoded_hash,
        )

        verification_finished.set()

        if not allow_verification_return.wait(
            timeout=10
        ):

            raise RuntimeError(
                "Test synchronization timed out."
            )

        return result

    monkeypatch.setattr(
        password_service,
        "verify_password",
        controlled_verify,
    )

    with ThreadPoolExecutor(
        max_workers=1
    ) as executor:

        future = executor.submit(
            login,
            database,
            "securityanalyst",
        )

        try:

            assert verification_finished.wait(
                timeout=10
            )

            if change == "password":

                assert (
                    user_repository.update_password_hash(
                        account["id"],
                        replacement_hash,
                        db_path=database,
                    )
                )

            else:

                assert user_repository.set_user_active(
                    account["id"],
                    False,
                    db_path=database,
                )

        finally:

            allow_verification_return.set()

        with pytest.raises(AuthenticationError):

            future.result(
                timeout=WORKER_TIMEOUT
            )

    assert session_count(database) == 1

    assert authenticate(
        database,
        existing,
    ) is None

    verify_database_integrity(database)


# ==========================================
# SEC-INT-08
# CONCURRENT SESSION ACTIVITY UPDATES
# ==========================================

def test_concurrent_session_activity_updates(
    database,
    users,
    clock,
):

    issued = login(
        database,
        "securityanalyst",
    )

    clock["now"] += 120

    results = parallel(
        lambda _: authenticate(
            database,
            issued,
            touch=True,
        ),
        range(12),
    )

    for identity in results:

        assert identity is not None

        assert identity.last_seen_at == NOW + 120

        assert identity.expires_at == NOW + 28800

    final_identity = authenticate(
        database,
        issued,
    )

    assert final_identity.last_seen_at == NOW + 120

    assert final_identity.expires_at == NOW + 28800

    assert session_count(database) == 1

    verify_database_integrity(database)


def test_concurrent_expired_session_cannot_revive(
    database,
    users,
    clock,
):

    issued = login(
        database,
        "securityanalyst",
    )

    clock["now"] += 1800

    before = session_snapshot(database)

    results = parallel(
        lambda _: authenticate(
            database,
            issued,
            touch=True,
        ),
        range(12),
    )

    assert all(
        result is None
        for result in results
    )

    assert session_snapshot(database) == before

    verify_database_integrity(database)


# ==========================================
# SEC-INT-09
# CRYPTOGRAPHIC OVERLOAD AND RECOVERY
# ==========================================

def test_concurrent_overload_and_recovery(
    database,
    users,
    monkeypatch,
):

    guard = CryptoConcurrencyGuard(
        max_concurrent=2,
        acquire_timeout=0,
    )

    monkeypatch.setattr(
        crypto_guard,
        "_DEFAULT_CRYPTO_GUARD",
        guard,
    )

    def worker(username):

        with pytest.raises(
            CryptoCapacityError
        ):

            login(
                database,
                username,
            )

        return True

    with crypto_operation():

        with crypto_operation():

            results = parallel(
                worker,
                [
                    "securityadmin",
                    "securityanalyst",
                    "securityviewer",
                    "unknownuser",
                ] * 2,
            )

            assert all(results)

    assert session_count(database) == 0

    recovered = login(
        database,
        "securityanalyst",
    )

    identity = authenticate(
        database,
        recovered,
    )

    assert identity is not None

    enforce_csrf(
        identity,
        recovered.csrf_token,
    )

    assert session_count(database) == 1

    verify_database_integrity(database)


# ==========================================
# SEC-INT-10
# DATABASE INTEGRITY AND TOKEN STORAGE
# ==========================================

def test_database_integrity_after_mixed_operations(
    database,
    users,
    concurrent_guard,
):

    sessions = parallel(
        lambda username: login(
            database,
            username,
        ),
        list(users) * 3,
    )

    for issued in sessions:

        identity = authenticate(
            database,
            issued,
            touch=True,
        )

        assert identity is not None

        enforce_csrf(
            identity,
            issued.csrf_token,
        )

    revoked_sessions = sessions[::2]

    results = parallel(
        lambda issued: auth.logout(
            issued.session_token,
            db_path=database,
        ),
        revoked_sessions,
    )

    assert all(results)

    with closing(
        sqlite3.connect(database)
    ) as connection:

        rows = connection.execute(
            """
            SELECT id, token_hash, csrf_token_hash
            FROM auth_sessions
            ORDER BY id
            """
        ).fetchall()

    assert len(rows) == 9

    stored = {
        row[0]: (row[1], row[2])
        for row in rows
    }

    for issued in sessions:

        assert stored[issued.session_id] == (
            hash_token(issued.session_token),
            hash_token(issued.csrf_token),
        )

        assert issued.session_token not in (
            stored[issued.session_id]
        )

        assert issued.csrf_token not in (
            stored[issued.session_id]
        )

    revoked_ids = {
        issued.session_id
        for issued in revoked_sessions
    }

    for issued in sessions:

        identity = authenticate(
            database,
            issued,
        )

        if issued.session_id in revoked_ids:

            assert identity is None

        else:

            assert identity is not None

    verify_database_integrity(database)
