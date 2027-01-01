"""Permanent security tests for initial administrator provisioning."""

import sqlite3

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

import pytest

from backend.auth import admin_provisioning as provisioning

from backend.auth.admin_provisioning import (
    provision_initial_admin,
    AdministratorAlreadyExistsError,
    UsernameAlreadyExistsError,
    ProvisioningDatabaseError,
)

from backend.auth.authentication_service import (
    login,
    authenticate,
)

from backend.auth.password_policy import PasswordPolicyError

from backend.auth.password_service import (
    hash_password,
    verify_password,
)

from backend.auth.user_repository import (
    create_user,
    get_user_credentials,
    set_user_active,
)

from backend.database.auth_migration import (
    initialize_auth_schema,
)


PASSWORD = "Synthetic administrator test password 2026!"

PUBLIC_FIELDS = {
    "id",
    "username",
    "role",
    "is_active",
    "created_at",
    "updated_at",
}


@pytest.fixture
def database(tmp_path):

    path = tmp_path / "auth.db"

    path.touch()

    initialize_auth_schema(path)

    return path


@pytest.fixture(scope="module")
def encoded_password():

    return hash_password(PASSWORD)


def query(database, sql, parameters=()):

    with closing(sqlite3.connect(database)) as connection:

        return connection.execute(
            sql,
            parameters,
        ).fetchall()


def execute(database, sql, parameters=()):

    with closing(sqlite3.connect(database)) as connection:

        with connection:

            connection.execute(
                sql,
                parameters,
            )


def count_users(database):

    return query(
        database,
        "SELECT COUNT(*) FROM users",
    )[0][0]


def count_admins(database):

    return query(
        database,
        "SELECT COUNT(*) FROM users WHERE role = ?",
        ("ADMIN",),
    )[0][0]


def create_admin(database, username="TestAdmin"):

    return provision_initial_admin(
        username,
        PASSWORD,
        db_path=database,
    )


def test_create_initial_administrator(database):

    result = create_admin(database)

    assert result["id"] > 0
    assert result["role"] == "ADMIN"
    assert result["is_active"] is True
    assert count_admins(database) == 1


def test_public_metadata_only(database):

    result = create_admin(database)

    assert set(result) == PUBLIC_FIELDS
    assert PASSWORD not in repr(result)
    assert "$argon2" not in repr(result)


def test_account_timestamps(database):

    result = create_admin(database)

    assert type(result["created_at"]) is int
    assert result["created_at"] > 0
    assert result["updated_at"] == result["created_at"]


@pytest.mark.parametrize(
    "username,expected",
    [
        ("Admin", "admin"),
        ("SOC.ADMIN", "soc.admin"),
        ("SOC_Admin", "soc_admin"),
        ("SOC-ADMIN", "soc-admin"),
        ("Admin123", "admin123"),
        ("abc", "abc"),
        ("A" * 64, "a" * 64),
    ],
)
def test_username_normalization(
    database,
    username,
    expected,
):

    result = create_admin(database, username)

    assert result["username"] == expected


@pytest.mark.parametrize(
    "username",
    [
        None,
        123,
        True,
        "",
        "ab",
        "a" * 65,
        " admin",
        "admin ",
        "admin user",
        "admin\n",
        "admin\x00",
        "admin@example.com",
        "admin/other",
        "admin\\other",
        "admin;DROP TABLE users",
        "admin' OR '1'='1",
        "admin\u00e9",
    ],
)
def test_invalid_username(database, username):

    with pytest.raises(ValueError):

        provision_initial_admin(
            username,
            PASSWORD,
            db_path=database,
        )

    assert count_users(database) == 0


@pytest.mark.parametrize(
    "password",
    [
        None,
        123,
        True,
        "",
        "short",
        "a" * 14,
        " " * 15,
        "a" * 129,
        "valid-password\x00",
        "\ud800" * 15,
    ],
)
def test_invalid_password(database, password):

    with pytest.raises(PasswordPolicyError):

        provision_initial_admin(
            "testadmin",
            password,
            db_path=database,
        )

    assert count_users(database) == 0


def test_password_is_argon2id(database):

    create_admin(database)

    credentials = get_user_credentials(
        "testadmin",
        db_path=database,
    )

    stored = credentials["password_hash"]

    assert stored.startswith("$argon2id$")
    assert stored != PASSWORD
    assert verify_password(PASSWORD, stored)
    assert not verify_password("wrong-password", stored)


def test_no_session_created(database):

    create_admin(database)

    assert query(
        database,
        "SELECT COUNT(*) FROM auth_sessions",
    ) == [(0,)]


def test_authentication_compatibility(database):

    result = create_admin(database)

    session = login(
        "testadmin",
        PASSWORD,
        db_path=database,
    )

    identity = authenticate(
        session.session_token,
        db_path=database,
        touch=False,
    )

    assert identity is not None
    assert identity.user_id == result["id"]
    assert identity.role == "ADMIN"


@pytest.mark.parametrize(
    "username",
    [
        "testadmin",
        "TESTADMIN",
        "anotheradmin",
    ],
)
def test_existing_admin_blocks_provisioning(
    database,
    username,
):

    create_admin(database)

    with pytest.raises(
        AdministratorAlreadyExistsError
    ):

        create_admin(database, username)

    assert count_admins(database) == 1


def test_disabled_admin_blocks_provisioning(database):

    result = create_admin(database)

    assert set_user_active(
        result["id"],
        False,
        db_path=database,
    )

    with pytest.raises(
        AdministratorAlreadyExistsError
    ):

        create_admin(database, "replacementadmin")

    assert count_admins(database) == 1


@pytest.mark.parametrize(
    "role",
    ["ANALYST", "VIEWER"],
)
def test_existing_non_admin_does_not_block(
    database,
    encoded_password,
    role,
):

    existing = create_user(
        "existinguser",
        encoded_password,
        db_path=database,
        role=role,
    )

    result = create_admin(database)

    assert result["id"] != existing["id"]
    assert count_users(database) == 2
    assert count_admins(database) == 1

    assert query(
        database,
        "SELECT role FROM users WHERE id = ?",
        (existing["id"],),
    ) == [(role,)]


@pytest.mark.parametrize(
    "username",
    [
        "existinguser",
        "ExistingUser",
        "EXISTINGUSER",
    ],
)
def test_duplicate_username_rejected(
    database,
    encoded_password,
    username,
):

    create_user(
        "existinguser",
        encoded_password,
        db_path=database,
        role="VIEWER",
    )

    with pytest.raises(
        UsernameAlreadyExistsError
    ):

        create_admin(database, username)

    assert count_users(database) == 1
    assert count_admins(database) == 0


@pytest.mark.parametrize(
    "db_path",
    [
        None,
        True,
        123,
        "",
        "   ",
    ],
)
def test_invalid_database_argument(db_path):

    with pytest.raises(
        ProvisioningDatabaseError
    ):

        provision_initial_admin(
            "testadmin",
            PASSWORD,
            db_path=db_path,
        )


def test_missing_database_not_created(tmp_path):

    missing = tmp_path / "missing.db"

    with pytest.raises(
        ProvisioningDatabaseError
    ):

        create_admin(missing)

    assert not missing.exists()


def test_directory_rejected(tmp_path):

    with pytest.raises(
        ProvisioningDatabaseError
    ):

        create_admin(tmp_path)


def test_uninitialized_database_rejected(tmp_path):

    database = tmp_path / "empty.db"

    database.touch()

    with pytest.raises(
        ProvisioningDatabaseError
    ):

        create_admin(database)


def test_corrupt_database_error_sanitized(tmp_path):

    database = tmp_path / "corrupt.db"

    database.write_bytes(
        b"This is not a SQLite database."
    )

    with pytest.raises(
        ProvisioningDatabaseError
    ) as error:

        create_admin(database)

    message = str(error.value)

    assert "not a database" not in message
    assert PASSWORD not in message
    assert str(database) not in message


def test_existing_admin_avoids_password_hashing(
    database,
    monkeypatch,
):

    create_admin(database)

    def unexpected_hash(password):

        pytest.fail(
            "Hashing should not occur."
        )

    monkeypatch.setattr(
        provisioning,
        "hash_password",
        unexpected_hash,
    )

    with pytest.raises(
        AdministratorAlreadyExistsError
    ):

        create_admin(database, "anotheradmin")


def test_duplicate_username_avoids_hashing(
    database,
    encoded_password,
    monkeypatch,
):

    create_user(
        "existinguser",
        encoded_password,
        db_path=database,
    )

    def unexpected_hash(password):

        pytest.fail(
            "Hashing should not occur."
        )

    monkeypatch.setattr(
        provisioning,
        "hash_password",
        unexpected_hash,
    )

    with pytest.raises(
        UsernameAlreadyExistsError
    ):

        create_admin(database, "existinguser")


def test_hashing_failure_creates_no_user(
    database,
    monkeypatch,
):

    def fail_hash(password):

        raise RuntimeError(
            "Synthetic hashing failure"
        )

    monkeypatch.setattr(
        provisioning,
        "hash_password",
        fail_hash,
    )

    with pytest.raises(RuntimeError):

        create_admin(database)

    assert count_users(database) == 0


def test_insert_failure_rolls_back(database):

    execute(
        database,
        """
        CREATE TRIGGER reject_admin_insert
        AFTER INSERT ON users
        WHEN NEW.role = 'ADMIN'
        BEGIN
            SELECT RAISE(
                ABORT,
                'synthetic internal database error'
            );
        END
        """,
    )

    with pytest.raises(
        ProvisioningDatabaseError
    ) as error:

        create_admin(database)

    assert count_users(database) == 0

    assert (
        "synthetic internal database error"
        not in str(error.value)
    )


def test_post_insert_failure_rolls_back(
    database,
    monkeypatch,
):

    from contextlib import contextmanager

    original_scope = provisioning.connection_scope

    scope_count = 0

    @contextmanager
    def failing_scope(db_path):

        nonlocal scope_count

        scope_count += 1

        current_scope = scope_count

        with original_scope(db_path) as connection:

            yield connection

            if current_scope == 2:

                raise sqlite3.OperationalError(
                    "Synthetic failure before commit"
                )

    monkeypatch.setattr(
        provisioning,
        "connection_scope",
        failing_scope,
    )

    with pytest.raises(
        ProvisioningDatabaseError
    ):

        create_admin(database)

    assert count_users(database) == 0


@pytest.mark.parametrize(
    "usernames",
    [
        ("adminone", "admintwo"),
        ("sameadmin", "SAMEADMIN"),
    ],
)
def test_concurrent_provisioning_is_atomic(
    database,
    encoded_password,
    monkeypatch,
    usernames,
):

    barrier = Barrier(2, timeout=10)

    def synchronized_hash(password):

        # Force both requests to complete their
        # preliminary checks before either inserts.

        barrier.wait()

        return encoded_password

    monkeypatch.setattr(
        provisioning,
        "hash_password",
        synchronized_hash,
    )

    def worker(username):

        try:

            create_admin(database, username)

            return "CREATED"

        except AdministratorAlreadyExistsError:

            return "REJECTED"

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        results = list(
            executor.map(worker, usernames)
        )

    assert sorted(results) == [
        "CREATED",
        "REJECTED",
    ]

    assert count_admins(database) == 1

    assert query(
        database,
        "SELECT COUNT(*) FROM auth_sessions",
    ) == [(0,)]


def test_database_integrity(database):

    create_admin(database)

    assert query(
        database,
        "PRAGMA integrity_check",
    ) == [("ok",)]

    assert query(
        database,
        "PRAGMA foreign_key_check",
    ) == []
