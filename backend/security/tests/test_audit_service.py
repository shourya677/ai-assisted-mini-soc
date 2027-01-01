import sqlite3

import pytest

from backend.security.audit_service import (
    AuditEvent,
    event_severity,
    initialize_audit_schema,
    list_audit_events,
    record_audit_event,
    try_record_audit_event,
)


@pytest.fixture
def database(tmp_path):
    path = tmp_path / "audit-test.db"

    with sqlite3.connect(path) as connection:
        connection.execute(
            "CREATE TABLE existing_data (value TEXT)"
        )
        connection.execute(
            "INSERT INTO existing_data VALUES (?)",
            ("preserved",),
        )

    initialize_audit_schema(path)
    return path


def test_schema_is_idempotent(database):
    initialize_audit_schema(database)
    initialize_audit_schema(database)

    with sqlite3.connect(database) as connection:
        value = connection.execute(
            "SELECT value FROM existing_data"
        ).fetchone()[0]

    assert value == "preserved"


@pytest.mark.parametrize("event", list(AuditEvent))
def test_every_event_persists(database, event):
    identifier = record_audit_event(
        event,
        db_path=database,
        actor_user_id=1,
        http_status=200,
    )

    rows = list_audit_events(db_path=database)

    assert identifier > 0
    assert len(rows) == 1
    assert rows[0]["event_type"] == event.value
    assert rows[0]["severity"] == event_severity(event)
    assert rows[0]["actor_user_id"] == 1


@pytest.mark.parametrize(
    "event,severity",
    [
        (AuditEvent.LOGIN_SUCCESS, "INFO"),
        (AuditEvent.LOGIN_FAILURE, "WARNING"),
        (AuditEvent.PERMISSION_DENIED, "WARNING"),
        (AuditEvent.CSRF_REJECTED, "WARNING"),
        (AuditEvent.RATE_LIMIT_EXCEEDED, "WARNING"),
        (AuditEvent.SECURITY_FAILURE, "ERROR"),
    ],
)
def test_severity(event, severity):
    assert event_severity(event) == severity


@pytest.mark.parametrize("actor", [0, -1, True, "1", 1.5])
def test_invalid_actor_rejected(database, actor):
    with pytest.raises(ValueError):
        record_audit_event(
            AuditEvent.LOGIN_SUCCESS,
            db_path=database,
            actor_user_id=actor,
        )


@pytest.mark.parametrize("status", [0, 99, 600, True, "200"])
def test_invalid_status_rejected(database, status):
    with pytest.raises(ValueError):
        record_audit_event(
            AuditEvent.LOGIN_SUCCESS,
            db_path=database,
            http_status=status,
        )


def test_arbitrary_event_rejected(database):
    with pytest.raises(ValueError):
        record_audit_event(
            "arbitrary-secret-content",
            db_path=database,
        )


def test_nullable_actor(database):
    record_audit_event(
        AuditEvent.LOGIN_FAILURE,
        db_path=database,
        http_status=401,
    )

    assert list_audit_events(
        db_path=database
    )[0]["actor_user_id"] is None


def test_secret_fields_not_supported(database):
    with pytest.raises(TypeError):
        record_audit_event(
            AuditEvent.LOGIN_FAILURE,
            db_path=database,
            password="synthetic-secret",
        )

    assert list_audit_events(db_path=database) == []


def test_missing_database_not_created(tmp_path):
    path = tmp_path / "missing.db"

    assert not try_record_audit_event(
        AuditEvent.LOGIN_FAILURE,
        db_path=path,
    )

    assert not path.exists()


def test_failure_message_is_generic(tmp_path, caplog):
    path = tmp_path / "sensitive-path.db"

    assert not try_record_audit_event(
        AuditEvent.LOGIN_FAILURE,
        db_path=path,
    )

    assert "Security audit persistence failed." in caplog.text
    assert "sensitive-path.db" not in caplog.text


def test_safe_record_success(database):
    assert try_record_audit_event(
        AuditEvent.LOGOUT_SUCCESS,
        db_path=database,
        http_status=200,
    )


def test_filter_and_pagination(database):
    for event in (
        AuditEvent.LOGIN_FAILURE,
        AuditEvent.LOGIN_SUCCESS,
        AuditEvent.LOGIN_FAILURE,
    ):
        record_audit_event(event, db_path=database)

    rows = list_audit_events(
        db_path=database,
        event=AuditEvent.LOGIN_FAILURE,
    )

    assert len(rows) == 2
    assert rows[0]["id"] > rows[1]["id"]

    page = list_audit_events(
        db_path=database,
        limit=1,
        offset=1,
    )

    assert len(page) == 1
    assert page[0]["event_type"] == "LOGIN_SUCCESS"


@pytest.mark.parametrize("limit", [0, -1, 501, True, "10"])
def test_invalid_query_limit(database, limit):
    with pytest.raises(ValueError):
        list_audit_events(db_path=database, limit=limit)


@pytest.mark.parametrize("offset", [-1, 100001, True, "0"])
def test_invalid_query_offset(database, offset):
    with pytest.raises(ValueError):
        list_audit_events(db_path=database, offset=offset)


def test_database_integrity(database):
    record_audit_event(
        AuditEvent.LOGIN_SUCCESS,
        db_path=database,
    )

    with sqlite3.connect(database) as connection:
        assert connection.execute(
            "PRAGMA integrity_check"
        ).fetchone()[0] == "ok"


def test_startup_initializes_audit_schema(tmp_path):
    from backend.auth.startup_service import initialize_application

    path = tmp_path / "startup.db"

    state = initialize_application(
        db_path=path,
        environ={
            "SOC_ENVIRONMENT": "testing",
            "SOC_TRUSTED_ORIGINS": "http://testserver",
        },
    )

    assert state.database_path == path.resolve()

    record_audit_event(
        AuditEvent.LOGIN_SUCCESS,
        db_path=path,
    )

    assert len(list_audit_events(db_path=path)) == 1