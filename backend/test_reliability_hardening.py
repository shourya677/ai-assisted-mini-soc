import sqlite3
from pathlib import Path
from unittest.mock import Mock

import pytest

from backend.database import connection
from backend.log_ingestion import streaming_event_store as store


def test_configuration_failure_closes_connection(monkeypatch, tmp_path):
    fake = Mock()
    fake.execute.side_effect = sqlite3.OperationalError("synthetic")
    monkeypatch.setattr(connection.sqlite3, "connect", lambda *a, **k: fake)

    with pytest.raises(sqlite3.OperationalError):
        connection.get_connection(tmp_path / "test.db")

    fake.close.assert_called_once()


def test_successful_transaction_commits(tmp_path):
    database = tmp_path / "commit.db"

    with connection.connection_scope(database) as conn:
        conn.execute("CREATE TABLE records (value INTEGER)")
        conn.execute("INSERT INTO records VALUES (42)")

    with connection.connection_scope(database) as conn:
        assert conn.execute("SELECT value FROM records").fetchone()[0] == 42


def test_failed_transaction_rolls_back(tmp_path):
    database = tmp_path / "rollback.db"

    with connection.connection_scope(database) as conn:
        conn.execute("CREATE TABLE records (value INTEGER)")

    with pytest.raises(ValueError):
        with connection.connection_scope(database) as conn:
            conn.execute("INSERT INTO records VALUES (42)")
            raise ValueError("synthetic")

    with connection.connection_scope(database) as conn:
        assert conn.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0


def test_interrupted_transaction_explicitly_rolls_back(monkeypatch):
    fake = Mock()
    monkeypatch.setattr(connection, "get_connection", lambda *a: fake)

    with pytest.raises(KeyboardInterrupt):
        with connection.connection_scope():
            raise KeyboardInterrupt()

    fake.rollback.assert_called_once()
    fake.close.assert_called_once()
    fake.commit.assert_not_called()


def test_commit_failure_rolls_back_and_closes(monkeypatch):
    fake = Mock()
    fake.commit.side_effect = sqlite3.OperationalError("synthetic")
    monkeypatch.setattr(connection, "get_connection", lambda *a: fake)

    with pytest.raises(sqlite3.OperationalError):
        with connection.connection_scope():
            pass

    fake.rollback.assert_called_once()
    fake.close.assert_called_once()


def test_streaming_connect_failure_removes_temp_file(monkeypatch, tmp_path):
    def fail(*args, **kwargs):
        raise sqlite3.OperationalError("synthetic")

    monkeypatch.setattr(store.sqlite3, "connect", fail)

    with pytest.raises(sqlite3.OperationalError):
        store.StreamingEventStore(directory=tmp_path)

    assert list(tmp_path.iterdir()) == []


def test_streaming_schema_failure_cleans_resources(monkeypatch, tmp_path):
    fake = Mock()
    fake.execute.side_effect = sqlite3.OperationalError("synthetic")
    monkeypatch.setattr(store.sqlite3, "connect", lambda *a, **k: fake)

    with pytest.raises(sqlite3.OperationalError):
        store.StreamingEventStore(directory=tmp_path)

    fake.close.assert_called_once()
    assert list(tmp_path.iterdir()) == []


def test_streaming_normal_cleanup(tmp_path):
    with store.StreamingEventStore(directory=tmp_path) as events:
        path = events.path
        assert path.exists()

    assert not path.exists()


def test_streaming_exception_cleanup(tmp_path):
    with pytest.raises(RuntimeError):
        with store.StreamingEventStore(directory=tmp_path) as events:
            path = events.path
            raise RuntimeError("synthetic")

    assert not path.exists()


def test_streaming_close_is_idempotent(tmp_path):
    events = store.StreamingEventStore(directory=tmp_path)
    events.close()
    events.close()
    assert not events.path.exists()


def test_cleanup_failure_is_logged(monkeypatch, tmp_path, caplog):
    events = store.StreamingEventStore(directory=tmp_path)
    original = Path.unlink

    def fail(self, *args, **kwargs):
        if self == events.path:
            raise PermissionError("synthetic")
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", fail)

    try:
        events.close()
        assert "Temporary event store cleanup failed." in caplog.text
    finally:
        original(events.path, missing_ok=True)
