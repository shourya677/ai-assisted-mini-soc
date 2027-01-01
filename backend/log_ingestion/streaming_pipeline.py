from pathlib import Path

from backend.log_ingestion.streaming_parser import iter_log_events
from backend.log_ingestion.streaming_event_store import StreamingEventStore
from backend.log_ingestion.streaming_detector import detect_streaming
from backend.log_ingestion.incident_manager import (
    correlate_alerts,
    append_new_incidents,
)


def process_log_file_streaming(
    file_path: str | Path,
    batch_size: int = 1000,
):
    """Parse a log incrementally and detect security events using temporary SQLite storage."""
    with StreamingEventStore() as store:
        for event in iter_log_events(file_path):
            store.append(event)

        store.commit()
        return detect_streaming(store, batch_size=batch_size)


def process_log_file_with_incidents_streaming(
    file_path: str | Path,
    persist: bool = True,
    batch_size: int = 1000,
):
    """Run streaming detection, correlate alerts, and optionally persist incidents."""
    alerts = process_log_file_streaming(
        file_path,
        batch_size=batch_size,
    )

    incidents = correlate_alerts(alerts)

    if persist and incidents:
        append_new_incidents(incidents)

    return alerts, incidents
