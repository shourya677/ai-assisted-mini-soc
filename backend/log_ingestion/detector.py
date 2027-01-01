
from collections import defaultdict
from dataclasses import dataclass
from datetime import timedelta

from backend.log_ingestion.parser import SecurityEvent


@dataclass
class SecurityAlert:
    rule: str
    source_ip: str
    attempts: int
    severity: str
    message: str


# Detection thresholds
FAILED_LOGIN_THRESHOLD = 3
PASSWORD_SPRAY_THRESHOLD = 5
PORT_SCAN_THRESHOLD = 10

# Detection windows
BRUTE_FORCE_WINDOW = timedelta(minutes=5)
PASSWORD_SPRAY_WINDOW = timedelta(minutes=5)
SUCCESS_AFTER_FAILURE_WINDOW = timedelta(minutes=10)
PORT_SCAN_WINDOW = timedelta(seconds=60)


def detect_brute_force(
    events: list[SecurityEvent],
) -> list[SecurityAlert]:
    """
    Detect authentication, privilege-related and network threats.

    Rules:
    1. Multiple failed logins from the same IP within five minutes.
    2. Failed logins targeting multiple usernames from the same IP
       within five minutes.
    3. Successful login after failed attempts for the same IP and
       username within ten minutes.
    4. Explicitly recorded privilege escalation indicators.
    5. Possible port scanning based on unique destination ports
       accessed by the same source IP against the same destination
       IP within sixty seconds.
    """

    alerts: list[SecurityAlert] = []

    failed_events = [
        event
        for event in events
        if event.event_type.upper() == "LOGIN_FAILED"
    ]

    # --------------------------------------------------
    # Rule 1: Brute-force detection
    # --------------------------------------------------

    failed_by_ip = defaultdict(list)

    for event in failed_events:
        failed_by_ip[event.source_ip].append(event)

    for source_ip, ip_events in failed_by_ip.items():
        ip_events.sort(key=lambda event: event.timestamp)

        best_window_events = []
        left = 0

        for right, current_event in enumerate(ip_events):
            while (
                current_event.timestamp - ip_events[left].timestamp
                > BRUTE_FORCE_WINDOW
            ):
                left += 1

            current_window = ip_events[left:right + 1]

            if len(current_window) > len(best_window_events):
                best_window_events = current_window

        if len(best_window_events) >= FAILED_LOGIN_THRESHOLD:
            alerts.append(
                SecurityAlert(
                    rule="Multiple Failed Logins",
                    source_ip=source_ip,
                    attempts=len(best_window_events),
                    severity="HIGH",
                    message=(
                        f"Possible brute-force attack detected from "
                        f"{source_ip}: "
                        f"{len(best_window_events)} failed logins "
                        f"within five minutes"
                    ),
                )
            )

    # --------------------------------------------------
    # Rule 2: Password spraying
    # --------------------------------------------------

    for source_ip, ip_events in failed_by_ip.items():
        ip_events.sort(key=lambda event: event.timestamp)

        left = 0
        best_usernames = set()

        for right, current_event in enumerate(ip_events):
            while (
                current_event.timestamp - ip_events[left].timestamp
                > PASSWORD_SPRAY_WINDOW
            ):
                left += 1

            current_window = ip_events[left:right + 1]

            usernames = {
                event.username
                for event in current_window
                if event.username
            }

            if len(usernames) > len(best_usernames):
                best_usernames = usernames

        if len(best_usernames) >= PASSWORD_SPRAY_THRESHOLD:
            alerts.append(
                SecurityAlert(
                    rule="Possible Password Spraying",
                    source_ip=source_ip,
                    attempts=len(best_usernames),
                    severity="HIGH",
                    message=(
                        f"Possible password spraying from {source_ip}: "
                        f"{len(best_usernames)} distinct usernames "
                        f"targeted within five minutes"
                    ),
                )
            )

    # --------------------------------------------------
    # Rule 3: Successful login after recent failures
    # --------------------------------------------------

    failed_by_account = defaultdict(list)

    for event in failed_events:
        key = (event.source_ip, event.username)
        failed_by_account[key].append(event.timestamp)

    for event in events:
        if event.event_type.upper() != "LOGIN_SUCCESS":
            continue

        key = (event.source_ip, event.username)

        recent_failures = [
            timestamp
            for timestamp in failed_by_account.get(key, [])
            if timedelta(0)
            <= event.timestamp - timestamp
            <= SUCCESS_AFTER_FAILURE_WINDOW
        ]

        if recent_failures:
            alerts.append(
                SecurityAlert(
                    rule="Successful Login After Failures",
                    source_ip=event.source_ip,
                    attempts=len(recent_failures),
                    severity="HIGH",
                    message=(
                        f"Successful login for {event.username} "
                        f"followed {len(recent_failures)} failed "
                        f"login(s) within ten minutes from "
                        f"{event.source_ip}"
                    ),
                )
            )

    # --------------------------------------------------
    # Rule 4: Explicit privilege escalation indicators
    # --------------------------------------------------

    privilege_events = {
        "PRIVILEGE_ESCALATION",
        "PRIVILEGE_GRANTED",
        "ADMIN_PRIVILEGE_GRANTED",
    }

    for event in events:
        if event.event_type.upper() not in privilege_events:
            continue

        alerts.append(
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

    # --------------------------------------------------
    # Rule 5: Port scanning detection
    # --------------------------------------------------

    network_events = [
        event
        for event in events
        if (
            event.event_type.upper() == "NETWORK_CONNECTION"
            and event.destination_ip
            and event.destination_port is not None
        )
    ]

    # Group by source IP and destination IP.
    network_by_pair = defaultdict(list)

    for event in network_events:
        key = (event.source_ip, event.destination_ip)
        network_by_pair[key].append(event)

    for (source_ip, destination_ip), pair_events in (
        network_by_pair.items()
    ):
        pair_events.sort(key=lambda event: event.timestamp)

        left = 0
        best_ports = set()

        for right, current_event in enumerate(pair_events):
            while (
                current_event.timestamp - pair_events[left].timestamp
                > PORT_SCAN_WINDOW
            ):
                left += 1

            current_window = pair_events[left:right + 1]

            unique_ports = {
                event.destination_port
                for event in current_window
                if event.destination_port is not None
            }

            if len(unique_ports) > len(best_ports):
                best_ports = unique_ports

        if len(best_ports) >= PORT_SCAN_THRESHOLD:
            alerts.append(
                SecurityAlert(
                    rule="Possible Port Scanning",
                    source_ip=source_ip,
                    attempts=len(best_ports),
                    severity="HIGH",
                    message=(
                        f"Possible port scanning detected from "
                        f"{source_ip} against {destination_ip}: "
                        f"{len(best_ports)} unique destination ports "
                        f"accessed within 60 seconds"
                    ),
                )
            )

    return alerts


if __name__ == "__main__":
    from datetime import datetime

    events = [
        SecurityEvent(
            timestamp=datetime(2026, 8, 19, 18, 0, 1),
            event_type="LOGIN_FAILED",
            username="admin",
            source_ip="192.168.1.10",
        ),
        SecurityEvent(
            timestamp=datetime(2026, 8, 19, 18, 1, 10),
            event_type="LOGIN_FAILED",
            username="admin",
            source_ip="192.168.1.10",
        ),
        SecurityEvent(
            timestamp=datetime(2026, 8, 19, 18, 1, 15),
            event_type="LOGIN_FAILED",
            username="admin",
            source_ip="192.168.1.10",
        ),
        SecurityEvent(
            timestamp=datetime(2026, 8, 19, 18, 2, 0),
            event_type="LOGIN_SUCCESS",
            username="admin",
            source_ip="192.168.1.10",
        ),
    ]

    detected_alerts = detect_brute_force(events)

    for alert in detected_alerts:
        print("\nALERT")
        print("Rule:", alert.rule)
        print("Source IP:", alert.source_ip)
        print("Attempts:", alert.attempts)
        print("Severity:", alert.severity)
        print("Message:", alert.message)
