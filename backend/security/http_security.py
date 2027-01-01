"""Bounded HTTP security controls for the Mini SOC API."""

import math
import time
from collections import OrderedDict, deque
from threading import Lock

from starlette.datastructures import MutableHeaders
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import JSONResponse

from backend.auth.http_config import (
    PRODUCTION,
    load_http_auth_config,
)

LOGIN_BODY_LIMIT = 8192
LOGIN_WINDOW = 60
CLIENT_LIMIT = 10
GLOBAL_LIMIT = 120
MAX_CLIENTS = 4096


class LoginRateLimiter:
    """Thread-safe, bounded, process-local admission control."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.clients = OrderedDict()
        self.global_attempts = deque()
        self.lock = Lock()

    def admit(self, client):
        with self.lock:
            now = self.clock()
            cutoff = now - LOGIN_WINDOW

            while (
                self.global_attempts
                and self.global_attempts[0] <= cutoff
            ):
                self.global_attempts.popleft()

            if len(self.global_attempts) >= GLOBAL_LIMIT:
                return max(
                    1,
                    math.ceil(
                        self.global_attempts[0]
                        + LOGIN_WINDOW - now
                    ),
                )

            expired = [
                key
                for key, attempts in self.clients.items()
                if not attempts or attempts[-1] <= cutoff
            ]

            for key in expired:
                del self.clients[key]

            attempts = self.clients.get(client)

            if attempts is None:
                if len(self.clients) >= MAX_CLIENTS:
                    return LOGIN_WINDOW

                attempts = deque()
                self.clients[client] = attempts

            while attempts and attempts[0] <= cutoff:
                attempts.popleft()

            if len(attempts) >= CLIENT_LIMIT:
                return max(
                    1,
                    math.ceil(
                        attempts[0] + LOGIN_WINDOW - now
                    ),
                )

            attempts.append(now)
            self.global_attempts.append(now)

            return None


class HttpSecurityMiddleware:
    """HTTP headers, transport policy and login admission."""

    def __init__(self, app, config=None, limiter=None):
        self.config = config or load_http_auth_config()
        self.limiter = limiter or LoginRateLimiter()

        self.app = CORSMiddleware(
            self.dispatch,
            allow_origins=self.config.cors_origins(),
            allow_credentials=True,
            allow_methods=[
                "GET", "HEAD", "POST", "PATCH", "OPTIONS"
            ],
            allow_headers=[
                "Content-Type", "X-CSRF-Token"
            ],
            expose_headers=["Retry-After"],
            max_age=600,
        )

        self.downstream = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.downstream(scope, receive, send)
            return

        async def secure_send(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)

                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                headers["Permissions-Policy"] = (
                    "camera=(), microphone=(), geolocation=()"
                )
                headers["Cache-Control"] = "no-store"

                if (
                    self.config.environment == PRODUCTION
                    and scope.get("scheme") == "https"
                ):
                    headers["Strict-Transport-Security"] = (
                        "max-age=31536000"
                    )

            await send(message)

        if (
            self.config.environment == PRODUCTION
            and scope.get("scheme") != "https"
        ):
            await self.reject(
                scope,
                receive,
                secure_send,
                400,
                "HTTPS is required.",
            )
            return

        await self.app(scope, receive, secure_send)

    @staticmethod
    async def reject(
        scope, receive, send, status, detail, headers=None
    ):
        response = JSONResponse(
            {"detail": detail},
            status_code=status,
            headers=headers,
        )

        await response(scope, receive, send)

    async def dispatch(self, scope, receive, send):
        path = scope.get("path", "").rstrip("/")

        if (
            scope.get("method") != "POST"
            or path != "/auth/login"
        ):
            await self.downstream(scope, receive, send)
            return

        peer = scope.get("client")
        client = str(peer[0]) if peer else "unknown"

        retry_after = self.limiter.admit(client)

        if retry_after is not None:
            await self.reject(
                scope, receive, send, 429,
                "Too many login attempts. Try again later.",
                {"Retry-After": str(retry_after)},
            )
            return

        lengths = [
            value
            for name, value in scope.get("headers", [])
            if name.lower() == b"content-length"
        ]

        declared = None

        if lengths:
            if (
                len(lengths) != 1
                or not lengths[0].isdigit()
                or len(lengths[0]) > 12
            ):
                await self.reject(
                    scope, receive, send, 400,
                    "Invalid request length.",
                )
                return

            declared = int(lengths[0])

            if declared > LOGIN_BODY_LIMIT:
                await self.reject(
                    scope, receive, send, 413,
                    "Authentication request is too large.",
                )
                return

        body = bytearray()

        while True:
            message = await receive()

            if message["type"] == "http.disconnect":
                return

            if message["type"] != "http.request":
                await self.reject(
                    scope, receive, send, 400,
                    "Invalid authentication request.",
                )
                return

            chunk = message.get("body", b"")

            if len(body) + len(chunk) > LOGIN_BODY_LIMIT:
                await self.reject(
                    scope, receive, send, 413,
                    "Authentication request is too large.",
                )
                return

            body.extend(chunk)

            if not message.get("more_body", False):
                break

        if declared is not None and declared != len(body):
            await self.reject(
                scope, receive, send, 400,
                "Invalid request length.",
            )
            return

        delivered = False

        async def replay():
            nonlocal delivered

            if not delivered:
                delivered = True
                return {
                    "type": "http.request",
                    "body": bytes(body),
                    "more_body": False,
                }

            return await receive()

        await self.downstream(scope, replay, send)
