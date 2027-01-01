"""ASGI request-body and concurrency protection for uploads."""

import json
from threading import Lock
from types import MappingProxyType

from backend.security.upload_policy import (
    MIB,
    UploadKind,
    get_upload_policy,
)


MULTIPART_OVERHEAD_BYTES = MIB
MAX_CONCURRENT_UPLOADS = 2


UPLOAD_REQUEST_LIMITS = MappingProxyType({
    "/logs/upload": (
        get_upload_policy(UploadKind.LEGACY_LOG).max_bytes
        + MULTIPART_OVERHEAD_BYTES
    ),
    "/logs/analyze": (
        get_upload_policy(UploadKind.LOG_ANALYSIS).max_bytes
        + MULTIPART_OVERHEAD_BYTES
    ),
    "/ml-detection/analyze": (
        get_upload_policy(UploadKind.ML_DATASET).max_bytes
        + MULTIPART_OVERHEAD_BYTES
    ),
})


class RequestBodyTooLarge(Exception):
    """The actual request body exceeded its permitted size."""


class InvalidRequestLength(Exception):
    """The request body does not match its declared length."""


class UploadCapacity:
    """Non-blocking, process-local upload admission control."""

    def __init__(self, maximum: int):
        if type(maximum) is not int or maximum < 1:
            raise ValueError("Invalid upload concurrency limit.")

        self._maximum = maximum
        self._active = 0
        self._lock = Lock()

    @property
    def active(self) -> int:
        with self._lock:
            return self._active

    def acquire(self) -> bool:
        with self._lock:
            if self._active >= self._maximum:
                return False

            self._active += 1
            return True

    def release(self) -> None:
        with self._lock:
            if self._active < 1:
                raise RuntimeError(
                    "Upload capacity release without acquisition."
                )

            self._active -= 1


def parse_content_length(headers):
    values = [
        value
        for name, value in headers
        if name.lower() == b"content-length"
    ]

    if not values:
        return None

    if len(values) != 1:
        raise InvalidRequestLength()

    value = values[0]

    if (
        not value
        or len(value) > 20
        or not value.isdigit()
    ):
        raise InvalidRequestLength()

    return int(value)


async def send_error(send, status, detail, *, retry=False):
    body = json.dumps(
        {"detail": detail},
        separators=(",", ":"),
    ).encode("utf-8")

    headers = [
        (b"content-type", b"application/json"),
        (b"content-length", str(len(body)).encode("ascii")),
        (b"cache-control", b"no-store"),
    ]

    if retry:
        headers.append((b"retry-after", b"1"))

    await send({
        "type": "http.response.start",
        "status": status,
        "headers": headers,
    })

    await send({
        "type": "http.response.body",
        "body": body,
        "more_body": False,
    })


class UploadGuardMiddleware:
    """Protect upload requests without buffering their full bodies.

    Install outside the multipart-parsing application.
    The downstream upload endpoint must consume the request body
    before starting its response.
    """

    def __init__(
        self,
        app,
        *,
        limits=None,
        max_concurrent=MAX_CONCURRENT_UPLOADS,
    ):
        self.app = app

        selected = (
            UPLOAD_REQUEST_LIMITS
            if limits is None
            else limits
        )

        self.limits = MappingProxyType(dict(selected))

        for path, limit in self.limits.items():
            if (
                not isinstance(path, str)
                or not path.startswith("/")
                or type(limit) is not int
                or limit < 1
            ):
                raise ValueError("Invalid upload request limit.")

        self.capacity = UploadCapacity(max_concurrent)

    async def __call__(self, scope, receive, send):
        if (
            scope.get("type") != "http"
            or scope.get("method") != "POST"
        ):
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "").rstrip("/")
        limit = self.limits.get(path)

        if limit is None:
            await self.app(scope, receive, send)
            return

        headers = scope.get("headers", [])

        try:
            declared = parse_content_length(headers)

            has_transfer_encoding = any(
                name.lower() == b"transfer-encoding"
                for name, _ in headers
            )

            if declared is not None and has_transfer_encoding:
                raise InvalidRequestLength()

        except InvalidRequestLength:
            await send_error(
                send, 400, "Invalid request length."
            )
            return

        if declared is not None and declared > limit:
            await send_error(
                send, 413, "Request exceeds the upload size limit."
            )
            return

        if not self.capacity.acquire():
            await send_error(
                send,
                429,
                "Upload capacity is temporarily exhausted.",
                retry=True,
            )
            return

        received = 0
        rejection = None
        response_started = False
        rejection_sent = False

        async def guarded_receive():
            nonlocal received, rejection

            if rejection == 413:
                raise RequestBodyTooLarge()

            if rejection == 400:
                raise InvalidRequestLength()

            message = await receive()

            if message["type"] != "http.request":
                return message

            received += len(message.get("body", b""))

            if received > limit:
                rejection = 413
                raise RequestBodyTooLarge()

            if declared is not None:
                if received > declared:
                    rejection = 400
                    raise InvalidRequestLength()

                if (
                    not message.get("more_body", False)
                    and received != declared
                ):
                    rejection = 400
                    raise InvalidRequestLength()

            return message

        async def reject_response():
            nonlocal rejection_sent, response_started

            if rejection_sent:
                return

            if response_started:
                raise RuntimeError(
                    "Upload rejected after response started."
                )

            rejection_sent = True
            response_started = True

            if rejection == 413:
                await send_error(
                    send,
                    413,
                    "Request exceeds the upload size limit.",
                )
            else:
                await send_error(
                    send,
                    400,
                    "Invalid request length.",
                )

        async def guarded_send(message):
            nonlocal response_started

            if rejection is not None:
                if not rejection_sent:
                    await reject_response()
                return

            if message["type"] == "http.response.start":
                response_started = True

            await send(message)

        try:
            try:
                await self.app(
                    scope,
                    guarded_receive,
                    guarded_send,
                )

            except (RequestBodyTooLarge, InvalidRequestLength):
                if rejection is None:
                    raise

                await reject_response()

            if rejection is not None and not rejection_sent:
                await reject_response()

        finally:
            self.capacity.release()