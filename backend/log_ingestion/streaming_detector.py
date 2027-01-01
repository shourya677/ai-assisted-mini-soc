
from collections import Counter, defaultdict, deque
from datetime import timedelta

from backend.log_ingestion.detector import (
    SecurityAlert,
    FAILED_LOGIN_THRESHOLD,
    PASSWORD_SPRAY_THRESHOLD,
    PORT_SCAN_THRESHOLD,
    BRUTE_FORCE_WINDOW,
    PASSWORD_SPRAY_WINDOW,
    SUCCESS_AFTER_FAILURE_WINDOW,
    PORT_SCAN_WINDOW,
)
from backend.log_ingestion.streaming_event_store import (
    StreamingEventStore,
    timestamp_key,
)


PRIVILEGE_EVENTS = {
    "PRIVILEGE_ESCALATION",
    "PRIVILEGE_GRANTED",
    "ADMIN_PRIVILEGE_GRANTED",
}


def detect_streaming(
    store: StreamingEventStore,
    batch_size: int = 1000,
) -> list[SecurityAlert]:

    if not isinstance(batch_size, int) or batch_size <= 0:
        raise ValueError("batch_size must be a positive integer.")

    failed_windows = defaultdict(deque)
    username_counts = defaultdict(Counter)

    port_windows = defaultdict(deque)
    port_counts = defaultdict(Counter)

    best_failures = defaultdict(int)
    best_usernames = defaultdict(int)
    best_ports = defaultdict(int)

    # Chronological pass: Rules 1, 2 and 5.
    for event in store.iter_events(batch_size=batch_size):
        event_type = event.event_type.upper()
        key = timestamp_key(event.timestamp)

        if event_type == "LOGIN_FAILED":
            source_ip = event.source_ip
            window = failed_windows[source_ip]
            counts = username_counts[source_ip]

            cutoff = key - int(BRUTE_FORCE_WINDOW.total_seconds() * 1_000_000)

            while window and window[0][0] < cutoff:
                _, expired_username = window.popleft()
                counts[expired_username] -= 1

                if counts[expired_username] <= 0:
                    del counts[expired_username]

            window.append((key, event.username))
            counts[event.username] += 1

            best_failures[source_ip] = max(
                best_failures[source_ip],
                len(window),
            )

            best_usernames[source_ip] = max(
                best_usernames[source_ip],
                sum(1 for username, count in counts.items()
                    if username and count > 0),
            )

        elif (
            event_type == "NETWORK_CONNECTION"
            and event.destination_ip
            and event.destination_port is not None
        ):
            pair = (event.source_ip, event.destination_ip)
            window = port_windows[pair]
            counts = port_counts[pair]

            cutoff = key - int(PORT_SCAN_WINDOW.total_seconds() * 1_000_000)

            while window and window[0][0] < cutoff:
                _, expired_port = window.popleft()
                counts[expired_port] -= 1

                if counts[expired_port] <= 0:
                    del counts[expired_port]

            window.append((key, event.destination_port))
            counts[event.destination_port] += 1

            best_ports[pair] = max(
                best_ports[pair],
                len(counts),
            )

    alerts = []

    # Rule 1: Preserve original first-seen source-IP order.
    for source_ip in store.first_seen_source_ips():
        attempts = best_failures[source_ip]

        if attempts >= FAILED_LOGIN_THRESHOLD:
            alerts.append(
                SecurityAlert(
                    rule="Multiple Failed Logins",
                    source_ip=source_ip,
                    attempts=attempts,
                    severity="HIGH",
                    message=(
                        f"Possible brute-force attack detected from "
                        f"{source_ip}: {attempts} failed logins "
                        f"within five minutes"
                    ),
                )
            )

    # Rule 2: Password spraying.
    for source_ip in store.first_seen_source_ips():
        attempts = best_usernames[source_ip]

        if attempts >= PASSWORD_SPRAY_THRESHOLD:
            alerts.append(
                SecurityAlert(
                    rule="Possible Password Spraying",
                    source_ip=source_ip,
                    attempts=attempts,
                    severity="HIGH",
                    message=(
                        f"Possible password spraying from {source_ip}: "
                        f"{attempts} distinct usernames "
                        f"targeted within five minutes"
                    ),
                )
            )

    # Rules 3 and 4: Preserve original input order.
    rule3_alerts = []
    rule4_alerts = []

    ten_minutes_us = int(
        SUCCESS_AFTER_FAILURE_WINDOW.total_seconds() * 1_000_000
    )

    for _, event in store.iter_events_in_input_order(
        batch_size=batch_size
    ):
        event_type = event.event_type.upper()

        if event_type == "LOGIN_SUCCESS":
            end_key = timestamp_key(event.timestamp)
            start_key = end_key - ten_minutes_us

            attempts = store.count_recent_failures(
                event.source_ip,
                event.username,
                start_key,
                end_key,
            )

            if attempts:
                rule3_alerts.append(
                    SecurityAlert(
                        rule="Successful Login After Failures",
                        source_ip=event.source_ip,
                        attempts=attempts,
                        severity="HIGH",
                        message=(
                            f"Successful login for {event.username} "
                            f"followed {attempts} failed "
                            f"login(s) within ten minutes from "
                            f"{event.source_ip}"
                        ),
                    )
                )

        elif event_type in PRIVILEGE_EVENTS:
            rule4_alerts.append(
                SecurityAlert(
                    rule="Privilege Escalation Indicator",
                    source_ip=event.source_ip,
                    attempts=1,
                    severity="HIGH",
                    message=(
                        f"Privilege-related event {event.event_type} "
                        f"recorded for {event.username} "
                        f"from {event.source_ip}"
                    ),
                )
            )

    alerts.extend(rule3_alerts)
    alerts.extend(rule4_alerts)

    # Rule 5: Preserve original first-seen pair order.
    for source_ip, destination_ip in store.first_seen_network_pairs():
        attempts = best_ports[(source_ip, destination_ip)]

        if attempts >= PORT_SCAN_THRESHOLD:
            alerts.append(
                SecurityAlert(
                    rule="Possible Port Scanning",
                    source_ip=source_ip,
                    attempts=attempts,
                    severity="HIGH",
                    message=(
                        f"Possible port scanning detected from "
                        f"{source_ip} against {destination_ip}: "
                        f"{attempts} unique destination ports "
                        f"accessed within 60 seconds"
                    ),
                )
            )

    return alerts
