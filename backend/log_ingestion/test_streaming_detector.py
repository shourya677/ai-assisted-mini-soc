from datetime import datetime, timedelta

from backend.log_ingestion.detector import detect_brute_force
from backend.log_ingestion.parser import SecurityEvent
from backend.log_ingestion.streaming_event_store import StreamingEventStore
from backend.log_ingestion.streaming_detector import detect_streaming


BASE_TIME = datetime(2026, 12, 4, 10, 0, 0)


def make_event(
    seconds,
    event_type,
    username="user1",
    source_ip="192.168.1.10",
    destination_ip="",
    destination_port=None,
):
    return SecurityEvent(
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        event_type=event_type,
        username=username,
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=destination_port,
        protocol="TCP",
    )


def compare_detectors(events, tmp_path):
    """Compare streaming results against the existing detector."""

    expected = detect_brute_force(events)

    with StreamingEventStore(directory=tmp_path) as store:
        for event in events:
            store.append(event)

        store.commit()
        actual = detect_streaming(store, batch_size=3)

    assert actual == expected


def test_streaming_brute_force_matches_original(tmp_path):
    events = [
        make_event(1, "LOGIN_FAILED"),
        make_event(30, "LOGIN_FAILED"),
        make_event(60, "LOGIN_FAILED"),
    ]

    compare_detectors(events, tmp_path)


def test_streaming_password_spraying_matches_original(tmp_path):
    events = [
        make_event(1, "LOGIN_FAILED", username="alice"),
        make_event(10, "LOGIN_FAILED", username="bob"),
        make_event(20, "LOGIN_FAILED", username="charlie"),
        make_event(30, "LOGIN_FAILED", username="david"),
        make_event(40, "LOGIN_FAILED", username="eve"),
    ]

    compare_detectors(events, tmp_path)


def test_streaming_success_after_failures_matches_original(tmp_path):
    events = [
        make_event(1, "LOGIN_FAILED", username="admin"),
        make_event(30, "LOGIN_FAILED", username="admin"),
        make_event(60, "LOGIN_SUCCESS", username="admin"),
    ]

    compare_detectors(events, tmp_path)


def test_streaming_privilege_escalation_matches_original(tmp_path):
    events = [
        make_event(1, "PRIVILEGE_ESCALATION"),
        make_event(
            2,
            "PRIVILEGE_GRANTED",
            username="admin",
            source_ip="192.168.1.20",
        ),
        make_event(
            3,
            "ADMIN_PRIVILEGE_GRANTED",
            username="root",
        ),
    ]

    compare_detectors(events, tmp_path)


def test_streaming_port_scanning_matches_original(tmp_path):
    events = [
        make_event(
            seconds,
            "NETWORK_CONNECTION",
            destination_ip="192.168.1.50",
            destination_port=port,
        )
        for seconds, port in enumerate(range(20, 30), start=1)
    ]

    compare_detectors(events, tmp_path)


def test_streaming_all_rules_together_match_original(tmp_path):
    events = [
        make_event(1, "LOGIN_FAILED", username="alice"),
        make_event(2, "LOGIN_FAILED", username="bob"),
        make_event(3, "LOGIN_FAILED", username="charlie"),
        make_event(4, "LOGIN_FAILED", username="david"),
        make_event(5, "LOGIN_FAILED", username="eve"),
        make_event(6, "LOGIN_SUCCESS", username="alice"),
        make_event(7, "PRIVILEGE_ESCALATION", username="admin"),
    ]

    events.extend(
        make_event(
            seconds,
            "NETWORK_CONNECTION",
            destination_ip="192.168.1.50",
            destination_port=port,
        )
        for seconds, port in enumerate(range(20, 30), start=10)
    )

    compare_detectors(events, tmp_path)


def test_streaming_exact_five_minute_boundary(tmp_path):
    events = [
        make_event(0, "LOGIN_FAILED"),
        make_event(150, "LOGIN_FAILED"),
        make_event(300, "LOGIN_FAILED"),
    ]

    compare_detectors(events, tmp_path)


def test_streaming_exact_ten_minute_boundary(tmp_path):
    events = [
        make_event(0, "LOGIN_FAILED", username="admin"),
        make_event(600, "LOGIN_SUCCESS", username="admin"),
    ]

    compare_detectors(events, tmp_path)


def test_streaming_exact_sixty_second_boundary(tmp_path):
    events = [
        make_event(
            seconds,
            "NETWORK_CONNECTION",
            destination_ip="192.168.1.50",
            destination_port=port,
        )
        for seconds, port in zip(
            [0, 6, 12, 18, 24, 30, 36, 42, 48, 60],
            range(1000, 1010),
        )
    ]

    compare_detectors(events, tmp_path)


def test_streaming_handles_multiple_source_ips(tmp_path):
    events = []

    for source_ip in ["192.168.1.10", "192.168.1.20"]:
        events.extend(
            make_event(
                seconds,
                "LOGIN_FAILED",
                source_ip=source_ip,
            )
            for seconds in [1, 10, 20]
        )

    compare_detectors(events, tmp_path)


def test_streaming_handles_empty_events(tmp_path):
    compare_detectors([], tmp_path)
