
from datetime import datetime, timedelta

from backend.log_ingestion.parser import SecurityEvent
from backend.log_ingestion.detector import detect_brute_force


BASE_TIME = datetime(2026, 8, 19, 18, 0, 0)


# ==================================================
# HELPER FUNCTIONS
# ==================================================

def make_event(
    event_type: str,
    username: str = "admin",
    source_ip: str = "192.168.1.10",
    minutes: int = 0,
) -> SecurityEvent:
    return SecurityEvent(
        timestamp=BASE_TIME + timedelta(minutes=minutes),
        event_type=event_type,
        username=username,
        source_ip=source_ip,
    )


def make_network_event(
    source_ip: str = "192.168.1.10",
    destination_ip: str = "192.168.1.20",
    destination_port: int = 22,
    seconds: int = 0,
    protocol: str = "TCP",
) -> SecurityEvent:
    return SecurityEvent(
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        event_type="NETWORK_CONNECTION",
        username="",
        source_ip=source_ip,
        destination_ip=destination_ip,
        destination_port=destination_port,
        protocol=protocol,
    )


def has_rule(alerts, rule):
    return any(alert.rule == rule for alert in alerts)


# ==================================================
# 1. BRUTE FORCE DETECTION
# ==================================================

def test_detect_brute_force():
    events = [
        make_event("LOGIN_FAILED"),
        make_event("LOGIN_FAILED", minutes=1),
        make_event("LOGIN_FAILED", minutes=2),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Multiple Failed Logins")


def test_brute_force_requires_at_least_three_failures():
    events = [
        make_event("LOGIN_FAILED", minutes=0),
        make_event("LOGIN_FAILED", minutes=1),
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Multiple Failed Logins")


def test_brute_force_within_five_minute_window():
    events = [
        make_event("LOGIN_FAILED", minutes=0),
        make_event("LOGIN_FAILED", minutes=2),
        make_event("LOGIN_FAILED", minutes=5),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Multiple Failed Logins")


def test_brute_force_outside_five_minute_window():
    events = [
        make_event("LOGIN_FAILED", minutes=0),
        make_event("LOGIN_FAILED", minutes=6),
        make_event("LOGIN_FAILED", minutes=12),
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Multiple Failed Logins")


def test_brute_force_from_different_ips_does_not_combine():
    events = [
        make_event("LOGIN_FAILED", source_ip="192.168.1.10"),
        make_event("LOGIN_FAILED", source_ip="192.168.1.11"),
        make_event("LOGIN_FAILED", source_ip="192.168.1.12"),
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Multiple Failed Logins")


def test_no_alert_for_single_failed_login():
    events = [
        make_event("LOGIN_FAILED"),
    ]

    alerts = detect_brute_force(events)

    assert alerts == []


# ==================================================
# 2. PASSWORD SPRAYING DETECTION
# ==================================================

def test_detect_password_spraying():
    events = [
        make_event("LOGIN_FAILED", username="user1"),
        make_event("LOGIN_FAILED", username="user2"),
        make_event("LOGIN_FAILED", username="user3"),
        make_event("LOGIN_FAILED", username="user4"),
        make_event("LOGIN_FAILED", username="user5"),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Possible Password Spraying")


def test_password_spraying_requires_distinct_usernames():
    events = [
        make_event("LOGIN_FAILED", username="admin", minutes=0),
        make_event("LOGIN_FAILED", username="admin", minutes=1),
        make_event("LOGIN_FAILED", username="admin", minutes=2),
        make_event("LOGIN_FAILED", username="admin", minutes=3),
        make_event("LOGIN_FAILED", username="admin", minutes=4),
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Possible Password Spraying")


def test_four_distinct_usernames_do_not_trigger_password_spraying():
    events = [
        make_event("LOGIN_FAILED", username="user1"),
        make_event("LOGIN_FAILED", username="user2"),
        make_event("LOGIN_FAILED", username="user3"),
        make_event("LOGIN_FAILED", username="user4"),
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Possible Password Spraying")


def test_password_spraying_within_five_minute_boundary():
    events = [
        make_event("LOGIN_FAILED", username="user1", minutes=0),
        make_event("LOGIN_FAILED", username="user2", minutes=1),
        make_event("LOGIN_FAILED", username="user3", minutes=2),
        make_event("LOGIN_FAILED", username="user4", minutes=3),
        make_event("LOGIN_FAILED", username="user5", minutes=5),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Possible Password Spraying")


def test_password_spraying_from_different_ips_does_not_combine():
    events = [
        make_event("LOGIN_FAILED", username="user1", source_ip="192.168.1.10"),
        make_event("LOGIN_FAILED", username="user2", source_ip="192.168.1.11"),
        make_event("LOGIN_FAILED", username="user3", source_ip="192.168.1.12"),
        make_event("LOGIN_FAILED", username="user4", source_ip="192.168.1.13"),
        make_event("LOGIN_FAILED", username="user5", source_ip="192.168.1.14"),
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Possible Password Spraying")


# ==================================================
# 3. SUCCESSFUL LOGIN AFTER FAILED ATTEMPTS
# ==================================================

def test_detect_successful_login_after_failures():
    events = [
        make_event("LOGIN_FAILED", minutes=0),
        make_event("LOGIN_FAILED", minutes=2),
        make_event("LOGIN_SUCCESS", minutes=5),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Successful Login After Failures")


def test_successful_login_without_failures():
    events = [
        make_event("LOGIN_SUCCESS"),
    ]

    alerts = detect_brute_force(events)

    assert alerts == []


def test_successful_login_exactly_ten_minutes_after_failure():
    events = [
        make_event("LOGIN_FAILED", minutes=0),
        make_event("LOGIN_SUCCESS", minutes=10),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Successful Login After Failures")


def test_old_failure_does_not_trigger_success_alert():
    events = [
        make_event("LOGIN_FAILED", minutes=0),
        make_event("LOGIN_SUCCESS", minutes=11),
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Successful Login After Failures")


def test_successful_login_with_different_username_does_not_match():
    events = [
        make_event("LOGIN_FAILED", username="admin", minutes=0),
        make_event("LOGIN_SUCCESS", username="guest", minutes=2),
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Successful Login After Failures")


def test_successful_login_from_different_ip_does_not_match():
    events = [
        make_event(
            "LOGIN_FAILED",
            source_ip="192.168.1.10",
            minutes=0,
        ),
        make_event(
            "LOGIN_SUCCESS",
            source_ip="192.168.1.20",
            minutes=2,
        ),
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Successful Login After Failures")


def test_success_before_failure_does_not_trigger_alert():
    events = [
        make_event("LOGIN_SUCCESS", minutes=0),
        make_event("LOGIN_FAILED", minutes=1),
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Successful Login After Failures")


# ==================================================
# 4. PRIVILEGE ESCALATION DETECTION
# ==================================================

def test_detect_privilege_escalation():
    events = [
        make_event("PRIVILEGE_ESCALATION"),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Privilege Escalation Indicator")


def test_detect_privilege_granted():
    events = [
        make_event("PRIVILEGE_GRANTED"),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Privilege Escalation Indicator")


def test_detect_admin_privilege_granted():
    events = [
        make_event("ADMIN_PRIVILEGE_GRANTED"),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Privilege Escalation Indicator")


# ==================================================
# 5. GENERAL DETECTION EDGE CASES
# ==================================================

def test_detection_works_with_unsorted_events():
    events = [
        make_event("LOGIN_FAILED", minutes=4),
        make_event("LOGIN_FAILED", minutes=0),
        make_event("LOGIN_FAILED", minutes=2),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Multiple Failed Logins")


def test_empty_event_list_returns_no_alerts():
    alerts = detect_brute_force([])

    assert alerts == []


def test_unrelated_events_do_not_trigger_alerts():
    events = [
        make_event("LOGOUT"),
        make_event("FILE_ACCESS"),
        make_event("SYSTEM_START"),
    ]

    alerts = detect_brute_force(events)

    assert alerts == []


def test_multiple_failed_logins_at_same_timestamp():
    events = [
        make_event("LOGIN_FAILED"),
        make_event("LOGIN_FAILED"),
        make_event("LOGIN_FAILED"),
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Multiple Failed Logins")


# ==================================================
# 6. PORT SCANNING DETECTION
# ==================================================

def test_detect_port_scanning():
    events = [
        make_network_event(destination_port=port)
        for port in range(20, 30)
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Possible Port Scanning")


def test_port_scanning_requires_ten_unique_ports():
    events = [
        make_network_event(destination_port=port)
        for port in range(20, 29)
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Possible Port Scanning")


def test_repeated_connections_to_same_port_do_not_trigger_scan():
    events = [
        make_network_event(
            destination_port=22,
            seconds=second,
        )
        for second in range(15)
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Possible Port Scanning")


def test_port_scanning_within_sixty_second_window():
    events = [
        make_network_event(
            destination_port=port,
            seconds=seconds,
        )
        for port, seconds in zip(
            range(20, 30),
            range(0, 60, 6),
        )
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Possible Port Scanning")


def test_port_scanning_outside_sixty_second_window():
    events = [
        make_network_event(
            destination_port=port,
            seconds=seconds,
        )
        for port, seconds in zip(
            range(20, 30),
            range(0, 100, 10),
        )
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Possible Port Scanning")


def test_port_scanning_from_different_ips_does_not_combine():
    events = [
        make_network_event(
            source_ip=f"192.168.1.{ip}",
            destination_port=port,
        )
        for ip, port in zip(
            range(10, 20),
            range(20, 30),
        )
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Possible Port Scanning")


def test_port_scanning_against_different_targets_does_not_combine():
    events = [
        make_network_event(
            destination_ip=f"192.168.1.{ip}",
            destination_port=port,
        )
        for ip, port in zip(
            range(20, 30),
            range(20, 30),
        )
    ]

    alerts = detect_brute_force(events)

    assert not has_rule(alerts, "Possible Port Scanning")


def test_port_scanning_alert_contains_correct_details():
    events = [
        make_network_event(destination_port=port)
        for port in range(20, 30)
    ]

    alerts = detect_brute_force(events)

    scan_alerts = [
        alert for alert in alerts
        if alert.rule == "Possible Port Scanning"
    ]

    assert len(scan_alerts) == 1
    assert scan_alerts[0].source_ip == "192.168.1.10"
    assert scan_alerts[0].attempts == 10
    assert scan_alerts[0].severity == "HIGH"
    assert "192.168.1.20" in scan_alerts[0].message



def test_port_scanning_works_with_unsorted_events():
    events = [
        make_network_event(
            destination_port=port,
            seconds=seconds,
        )
        for port, seconds in reversed(
            list(zip(range(20, 30), range(0, 60, 6)))
        )
    ]

    alerts = detect_brute_force(events)

    assert has_rule(alerts, "Possible Port Scanning")

