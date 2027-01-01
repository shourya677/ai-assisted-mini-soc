from datetime import datetime
from pathlib import Path

import pytest

from backend.log_ingestion.parser import SecurityEvent
from backend.log_ingestion.streaming_event_store import StreamingEventStore


def make_event(
    second: int,
    source_ip: str = "192.168.1.10",
) -> SecurityEvent:
    return SecurityEvent(
        timestamp=datetime(2026, 12, 4, 10, 0, second),
        event_type="FAILED_LOGIN",
        username="test_user",
        source_ip=source_ip,
        destination_ip="192.168.1.20",
        destination_port=443,
        protocol="TCP",
    )


def test_store_writes_and_reads_events(tmp_path):
    with StreamingEventStore(directory=tmp_path) as store:
        first = make_event(1)
        second = make_event(2)

        store.append(first)
        store.append(second)

        events = list(store.iter_events())

        assert events == [first, second]


def test_store_reads_events_in_batches(tmp_path):
    with StreamingEventStore(directory=tmp_path) as store:
        expected = [make_event(i) for i in range(1, 8)]

        for event in expected:
            store.append(event)

        actual = list(store.iter_events(batch_size=2))

        assert actual == expected


def test_store_preserves_all_event_fields(tmp_path):
    original = SecurityEvent(
        timestamp=datetime(2026, 12, 4, 12, 30, 45),
        event_type="NETWORK_CONNECTION",
        username="alice",
        source_ip="10.0.0.5",
        destination_ip="10.0.0.8",
        destination_port=8080,
        protocol="UDP",
    )

    with StreamingEventStore(directory=tmp_path) as store:
        store.append(original)
        restored = list(store.iter_events())[0]

    assert restored == original


def test_store_rejects_invalid_batch_size(tmp_path):
    with StreamingEventStore(directory=tmp_path) as store:
        with pytest.raises(ValueError):
            list(store.iter_events(batch_size=0))

        with pytest.raises(ValueError):
            list(store.iter_events(batch_size=-1))


def test_store_rejects_non_event_objects(tmp_path):
    with StreamingEventStore(directory=tmp_path) as store:
        with pytest.raises(TypeError):
            store.append("not a security event")


def test_store_removes_temporary_database(tmp_path):
    store = StreamingEventStore(directory=tmp_path)
    database_path = store.path

    assert database_path.exists()

    store.close()

    assert not database_path.exists()


def test_store_can_be_closed_more_than_once(tmp_path):
    store = StreamingEventStore(directory=tmp_path)

    store.close()
    store.close()

    assert not store.path.exists()


def test_store_rejects_operations_after_close(tmp_path):
    store = StreamingEventStore(directory=tmp_path)
    store.close()

    with pytest.raises(RuntimeError):
        store.append(make_event(1))

    with pytest.raises(RuntimeError):
        list(store.iter_events())


def test_store_rejects_non_positive_batch_size_type(tmp_path):
    with StreamingEventStore(directory=tmp_path) as store:
        with pytest.raises(ValueError):
            list(store.iter_events(batch_size=1.5))
