
"""Capture security outcomes without storing request credentials."""

from starlette.concurrency import run_in_threadpool

from backend.security.audit_service import (
    AuditEvent,
    try_record_audit_event,
)


def classify_event(method, path, status, csrf_rejected=False):
    """Classify known operations and security response outcomes."""

    if method == "OPTIONS":
        return None

    if method == "POST" and path == "/auth/login":
        if status == 429:
            return AuditEvent.RATE_LIMIT_EXCEEDED
        if status == 401:
            return AuditEvent.LOGIN_FAILURE
        if status == 403:
            return AuditEvent.CSRF_REJECTED
        if 200 <= status < 300:
            return AuditEvent.LOGIN_SUCCESS
        if status >= 500:
            return AuditEvent.SECURITY_FAILURE
        return None

    if status == 401:
        return AuditEvent.AUTHENTICATION_DENIED

    if status == 403:
        if csrf_rejected:
            return AuditEvent.CSRF_REJECTED
        return AuditEvent.PERMISSION_DENIED

    if not 200 <= status < 300:
        return None

    if method == "POST" and path == "/auth/logout":
        return AuditEvent.LOGOUT_SUCCESS

    if method not in {"POST", "PATCH", "PUT", "DELETE"}:
        return None

    if path == "/alerts/{alert_id}/acknowledge":
        return AuditEvent.ALERT_ACKNOWLEDGED

    if path == "/alerts/{alert_id}/resolve":
        return AuditEvent.ALERT_RESOLVED

    if path.startswith("/incidents/"):
        return AuditEvent.INCIDENT_MODIFIED

    return None


class SecurityAuditMiddleware:
    """Record selected HTTP security events before response delivery."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):

        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def audit_send(message):

            if message["type"] == "http.response.start":

                state = scope.get("state", {})
                application = scope.get("app")

                startup = getattr(
                    getattr(application, "state", None),
                    "startup_state",
                    None,
                )

                route = scope.get("route")

                path = getattr(route, "path", None)

                if path is None:
                    path = scope.get("path", "")

                event = classify_event(
                    scope.get("method", ""),
                    path,
                    message["status"],
                    state.get("audit_csrf_rejected") is True,
                )

                # Additional operations are selected from trusted
                # route templates discovered during integration.
                if event is None:
                    if 200 <= message["status"] < 300:
                        event = SOC_MUTATION_EVENTS.get((
                            scope.get("method", ""),
                            path,
                        ))

                if startup is not None and event is not None:

                    actor = state.get("audit_actor_user_id")

                    if type(actor) is not int or actor <= 0:
                        actor = None

                    await run_in_threadpool(
                        try_record_audit_event,
                        event,
                        db_path=startup.database_path,
                        actor_user_id=actor,
                        http_status=message["status"],
                    )

            await send(message)

        await self.app(scope, receive, audit_send)


SOC_MUTATION_EVENTS = {
    ("POST", "/logs/analyze"): AuditEvent.LOG_ANALYSIS_COMPLETED,
    ("POST", "/ml-detection/analyze"): AuditEvent.ML_ANALYSIS_COMPLETED,
    ('PATCH', '/incidents/{incident_id}/status'): AuditEvent.INCIDENT_MODIFIED,
    ('POST', '/logs/upload'): AuditEvent.LOG_UPLOADED,
}
