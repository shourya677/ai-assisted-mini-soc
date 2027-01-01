"""Permanent database migration and application startup tests."""

import sqlite3

from contextlib import closing
from pathlib import Path

import pytest

from backend.auth.startup_service import (
    StartupState,
    initialize_application,
    resolve_database_path,
)
from backend.auth.http_config import (
    HttpConfigurationError,
)
from backend.auth.admin_provisioning import (
    provision_initial_admin,
)
from backend.auth.authentication_service import (
    login,
    authenticate,
)
from backend.database.init_db import (
    initialize_database,
)


TEST_ENVIRONMENT = {
    "SOC_ENVIRONMENT": "testing",
    "SOC_TRUSTED_ORIGINS": "http://testserver",
}

PRODUCTION_ENVIRONMENT = {
    "SOC_ENVIRONMENT": "production",
    "SOC_TRUSTED_ORIGINS": "https://soc.example.com",
}

PASSWORD = "SyntheticStartupTestPassword2026!"

APPLICATION_TABLES = {
    "security_events",
    "alerts",
    "incidents",
    "incident_alerts",
    "alert_statuses",
    "ml_alerts",
    "ml_processing_runs",
}

AUTH_TABLES = {
    "users",
    "auth_sessions",
}


def query(database, statement, parameters=()):

    with closing(sqlite3.connect(database)) as connection:

        return connection.execute(
            statement,
            parameters,
        ).fetchall()


def table_names(database):

    return {
        row[0]
        for row in query(
            database,
            """
            SELECT name
            FROM sqlite_master
            WHERE type = 'table'
            AND name NOT LIKE 'sqlite_%'
            """,
        )
    }


def start(database, environment=None):

    return initialize_application(
        db_path=database,
        environ=(
            TEST_ENVIRONMENT
            if environment is None
            else environment
        ),
    )


@pytest.fixture
def database(tmp_path):

    return tmp_path / "startup.db"


def test_startup_returns_state(database):

    state = start(database)

    assert isinstance(state, StartupState)
    assert state.database_path == database.resolve()
    assert state.http_config.environment == "testing"


def test_startup_creates_database(database):

    assert not database.exists()

    start(database)

    assert database.is_file()


def test_startup_creates_all_application_tables(database):

    start(database)

    assert APPLICATION_TABLES <= table_names(database)


def test_startup_creates_authentication_tables(database):

    start(database)

    assert AUTH_TABLES <= table_names(database)


def test_startup_creates_no_default_users(database):

    start(database)

    assert query(
        database,
        "SELECT COUNT(*) FROM users",
    ) == [(0,)]


def test_startup_creates_no_default_sessions(database):

    start(database)

    assert query(
        database,
        "SELECT COUNT(*) FROM auth_sessions",
    ) == [(0,)]


def test_startup_database_integrity(database):

    start(database)

    assert query(
        database,
        "PRAGMA integrity_check",
    ) == [("ok",)]


def test_startup_foreign_key_integrity(database):

    start(database)

    assert query(
        database,
        "PRAGMA foreign_key_check",
    ) == []


def test_existing_database_migration(database):

    initialize_database(database)

    original_tables = table_names(database)

    assert APPLICATION_TABLES <= original_tables

    assert not AUTH_TABLES.intersection(
        original_tables
    )

    start(database)

    assert original_tables <= table_names(database)

    assert AUTH_TABLES <= table_names(database)


def test_migration_preserves_application_schema(database):

    initialize_database(database)

    statement = """
        SELECT name, sql
        FROM sqlite_master
        WHERE type = 'table'
        AND name NOT LIKE 'sqlite_%'
        ORDER BY name
    """

    before = dict(query(database, statement))

    start(database)

    after = dict(query(database, statement))

    assert all(
        after[name] == definition
        for name, definition in before.items()
    )


def test_repeated_startup_is_idempotent(database):

    start(database)

    before = query(
        database,
        """
        SELECT type, name, sql
        FROM sqlite_master
        ORDER BY type, name
        """,
    )

    start(database)
    start(database)

    after = query(
        database,
        """
        SELECT type, name, sql
        FROM sqlite_master
        ORDER BY type, name
        """,
    )

    assert before == after


def test_repeated_startup_preserves_administrator(database):

    start(database)

    provision_initial_admin(
        "StartupAdmin",
        PASSWORD,
        db_path=database,
    )

    before = query(
        database,
        "SELECT * FROM users ORDER BY id",
    )

    start(database)

    after = query(
        database,
        "SELECT * FROM users ORDER BY id",
    )

    assert before == after
    assert len(after) == 1


def test_repeated_startup_preserves_sessions(database):

    start(database)

    provision_initial_admin(
        "StartupAdmin",
        PASSWORD,
        db_path=database,
    )

    issued = login(
        "StartupAdmin",
        PASSWORD,
        db_path=database,
    )

    before = query(
        database,
        "SELECT * FROM auth_sessions ORDER BY id",
    )

    start(database)

    after = query(
        database,
        "SELECT * FROM auth_sessions ORDER BY id",
    )

    assert before == after
    assert len(after) == 1

    identity = authenticate(
        issued.session_token,
        db_path=database,
        touch=False,
    )

    assert identity is not None
    assert identity.username == "startupadmin"
    assert identity.role == "ADMIN"


def test_production_startup_configuration(database):

    state = start(
        database,
        PRODUCTION_ENVIRONMENT,
    )

    assert state.http_config.is_production
    assert state.http_config.secure_cookies


@pytest.mark.parametrize(
    "environment",
    [
        {"SOC_ENVIRONMENT": "invalid"},
        {"SOC_ENVIRONMENT": "production"},
        {
            "SOC_ENVIRONMENT": "production",
            "SOC_TRUSTED_ORIGINS": "http://soc.example.com",
        },
        {
            "SOC_ENVIRONMENT": "testing",
            "SOC_TRUSTED_ORIGINS": "*",
        },
    ],
)
def test_invalid_configuration_prevents_database_creation(
    database,
    environment,
):

    with pytest.raises(HttpConfigurationError):

        start(database, environment)

    assert not database.exists()


def test_invalid_configuration_preserves_existing_database(
    database,
):

    start(database)

    before = database.read_bytes()

    with pytest.raises(HttpConfigurationError):

        start(
            database,
            {"SOC_ENVIRONMENT": "production"},
        )

    assert database.read_bytes() == before


@pytest.mark.parametrize(
    "value",
    [None, 123, True, "", "   "],
)
def test_invalid_database_path_rejected(value):

    with pytest.raises(ValueError):

        resolve_database_path(value)


def test_directory_database_path_rejected(tmp_path):

    with pytest.raises(ValueError):

        resolve_database_path(tmp_path)


def test_database_path_is_absolute(database):

    result = resolve_database_path(database)

    assert isinstance(result, Path)
    assert result.is_absolute()


def test_nested_database_directory_created(tmp_path):

    database = (
        tmp_path / "nested" / "storage" / "soc.db"
    )

    start(database)

    assert database.is_file()


def test_corrupt_database_rejected(database):

    database.write_bytes(b"Not a SQLite database")

    with pytest.raises(sqlite3.DatabaseError):

        start(database)


def configure_api_environment(
    monkeypatch,
    database,
    environment,
):

    import backend.api as api_module
    import backend.database.connection as database_connection

    monkeypatch.setattr(
        database_connection,
        "DB_PATH",
        database,
    )

    monkeypatch.setattr(
        api_module,
        "ML_ALERT_DB_PATH",
        str(database),
    )

    monkeypatch.setenv(
        "SOC_ENVIRONMENT",
        environment["SOC_ENVIRONMENT"],
    )

    monkeypatch.setenv(
        "SOC_TRUSTED_ORIGINS",
        environment["SOC_TRUSTED_ORIGINS"],
    )

    return api_module


def test_fastapi_lifespan_initializes_and_cleans_state(
    database,
    monkeypatch,
):

    from fastapi.testclient import TestClient

    api_module = configure_api_environment(
        monkeypatch,
        database,
        TEST_ENVIRONMENT,
    )

    with TestClient(api_module.app) as client:

        state = api_module.app.state.startup_state

        assert state.database_path == database.resolve()

        assert AUTH_TABLES <= table_names(database)

        assert client.get("/health").status_code == 200

    assert not hasattr(
        api_module.app.state,
        "startup_state",
    )


@pytest.mark.parametrize(
    "environment",
    ["development", "testing"],
)
def test_nonproduction_startup_calls_seed_service(
    database,
    monkeypatch,
    environment,
):

    from fastapi.testclient import TestClient

    configuration = {
        "SOC_ENVIRONMENT": environment,
        "SOC_TRUSTED_ORIGINS": "http://localhost:5173",
    }

    api_module = configure_api_environment(
        monkeypatch,
        database,
        configuration,
    )

    calls = []

    monkeypatch.setattr(
        api_module,
        "seed_sample_alerts",
        lambda: calls.append(True),
    )

    with TestClient(api_module.app):

        assert calls == [True]


def test_production_startup_does_not_seed_sample_alerts(
    database,
    monkeypatch,
):

    from fastapi.testclient import TestClient

    api_module = configure_api_environment(
        monkeypatch,
        database,
        PRODUCTION_ENVIRONMENT,
    )

    calls = []

    monkeypatch.setattr(
        api_module,
        "seed_sample_alerts",
        lambda: calls.append(True),
    )

    with TestClient(api_module.app):

        assert calls == []

        assert query(
            database,
            "SELECT COUNT(*) FROM alerts",
        ) == [(0,)]


def test_fastapi_invalid_production_configuration_fails_closed(
    database,
    monkeypatch,
):

    from fastapi.testclient import TestClient

    api_module = configure_api_environment(
        monkeypatch,
        database,
        PRODUCTION_ENVIRONMENT,
    )

    monkeypatch.delenv(
        "SOC_TRUSTED_ORIGINS",
        raising=False,
    )

    with pytest.raises(HttpConfigurationError):

        with TestClient(api_module.app):

            pytest.fail(
                "Invalid configuration allowed startup."
            )

    assert not database.exists()

    assert not hasattr(
        api_module.app.state,
        "startup_state",
    )


def test_fastapi_compatibility_entrypoint():

    from backend.api import app
    from backend.app.main import app as compatibility_app

    assert compatibility_app is app
