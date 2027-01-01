import asyncio
import json

import pytest

from backend.security.upload_guard import (
    MAX_CONCURRENT_UPLOADS,
    UPLOAD_REQUEST_LIMITS,
    InvalidRequestLength,
    UploadCapacity,
    UploadGuardMiddleware,
    parse_content_length,
)

from backend.security.upload_policy import MIB, GIB


async def invoke(
    app,
    *,
    chunks=(b"data",),
    headers=(),
    path="/logs/analyze",
    method="POST",
):
    messages = [
        {
            "type": "http.request",
            "body": chunk,
            "more_body": index < len(chunks) - 1,
        }
        for index, chunk in enumerate(chunks)
    ]

    incoming = iter(messages)
    outgoing = []

    async def receive():
        return next(
            incoming,
            {"type": "http.disconnect"},
        )

    async def send(message):
        outgoing.append(message)

    await app(
        {
            "type": "http",
            "method": method,
            "path": path,
            "headers": list(headers),
        },
        receive,
        send,
    )

    return outgoing


async def echo_app(scope, receive, send):
    size = 0

    while True:
        message = await receive()

        if message["type"] == "http.disconnect":
            return

        size += len(message.get("body", b""))

        if not message.get("more_body", False):
            break

    await send({
        "type": "http.response.start",
        "status": 200,
        "headers": [],
    })

    await send({
        "type": "http.response.body",
        "body": str(size).encode("ascii"),
        "more_body": False,
    })


def make_guard(app=echo_app, maximum=2):
    return UploadGuardMiddleware(
        app,
        limits={"/logs/analyze": 8},
        max_concurrent=maximum,
    )


def assert_status(messages, expected):
    starts = [
        message
        for message in messages
        if message["type"] == "http.response.start"
    ]

    assert len(starts) == 1
    assert starts[0]["status"] == expected


def test_default_configuration():
    assert MAX_CONCURRENT_UPLOADS == 2
    assert UPLOAD_REQUEST_LIMITS["/logs/upload"] == 101 * MIB
    assert UPLOAD_REQUEST_LIMITS["/logs/analyze"] == 101 * MIB
    assert (
        UPLOAD_REQUEST_LIMITS["/ml-detection/analyze"]
        == GIB + MIB
    )


@pytest.mark.parametrize(
    "headers,expected",
    [
        ([], None),
        ([(b"content-length", b"0")], 0),
        ([(b"content-length", b"8")], 8),
        ([(b"Content-Length", b"123")], 123),
        ([(b"content-length", b"0008")], 8),
    ],
)
def test_valid_content_length(headers, expected):
    assert parse_content_length(headers) == expected


@pytest.mark.parametrize(
    "values",
    [
        [b""],
        [b"-1"],
        [b"+1"],
        [b"1.5"],
        [b" 8"],
        [b"8 "],
        [b"8,8"],
        [b"abc"],
        [b"\xff"],
        [b"9" * 21],
        [b"8", b"8"],
        [b"8", b"9"],
    ],
)
def test_invalid_content_length(values):
    headers = [
        (b"content-length", value)
        for value in values
    ]

    with pytest.raises(InvalidRequestLength):
        parse_content_length(headers)


@pytest.mark.parametrize(
    "chunks,headers",
    [
        ((b"a",), ()),
        ((b"12345678",), ()),
        ((b"1234", b"5678"), ()),
        ((b"1234",), ((b"content-length", b"4"),)),
        (
            (b"1234", b"5678"),
            ((b"content-length", b"8"),),
        ),
        (
            (b"",),
            ((b"content-length", b"0"),),
        ),
    ],
)
def test_accepted_requests(chunks, headers):
    guard = make_guard()

    messages = asyncio.run(
        invoke(guard, chunks=chunks, headers=headers)
    )

    assert_status(messages, 200)
    assert guard.capacity.active == 0


@pytest.mark.parametrize(
    "chunks,headers,status",
    [
        (
            (b"123456789",),
            (),
            413,
        ),
        (
            (b"1234", b"56789"),
            (),
            413,
        ),
        (
            (b"data",),
            ((b"content-length", b"9"),),
            413,
        ),
        (
            (b"data",),
            ((b"content-length", b"-1"),),
            400,
        ),
        (
            (b"data",),
            ((b"content-length", b"3"),),
            400,
        ),
        (
            (b"data",),
            ((b"content-length", b"5"),),
            400,
        ),
        (
            (b"123456789",),
            ((b"content-length", b"8"),),
            413,
        ),
        (
            (b"data",),
            (
                (b"content-length", b"4"),
                (b"transfer-encoding", b"chunked"),
            ),
            400,
        ),
    ],
)
def test_rejected_requests(chunks, headers, status):
    guard = make_guard()

    messages = asyncio.run(
        invoke(guard, chunks=chunks, headers=headers)
    )

    assert_status(messages, status)
    assert guard.capacity.active == 0

    response = json.loads(messages[-1]["body"])
    assert "detail" in response


def test_oversized_header_rejected_before_app():
    async def forbidden(scope, receive, send):
        pytest.fail("Downstream application must not run.")

    guard = make_guard(forbidden)

    messages = asyncio.run(
        invoke(
            guard,
            headers=((b"content-length", b"9"),),
        )
    )

    assert_status(messages, 413)


@pytest.mark.parametrize(
    "path,method",
    [
        ("/health", "POST"),
        ("/auth/login", "POST"),
        ("/alerts", "POST"),
        ("/logs/analyze", "GET"),
        ("/logs/analyze", "OPTIONS"),
    ],
)
def test_unrelated_requests_pass_through(path, method):
    guard = make_guard()

    messages = asyncio.run(
        invoke(
            guard,
            path=path,
            method=method,
            chunks=(b"123456789",),
        )
    )

    assert_status(messages, 200)


def test_trailing_slash_protected():
    guard = make_guard()

    messages = asyncio.run(
        invoke(
            guard,
            path="/logs/analyze/",
            chunks=(b"123456789",),
        )
    )

    assert_status(messages, 413)


def test_downstream_error_conversion_preserves_413():
    async def converting_app(scope, receive, send):
        try:
            await echo_app(scope, receive, send)
        except Exception:
            await send({
                "type": "http.response.start",
                "status": 400,
                "headers": [],
            })

            await send({
                "type": "http.response.body",
                "body": b"parser error",
                "more_body": False,
            })

    guard = make_guard(converting_app)

    messages = asyncio.run(
        invoke(guard, chunks=(b"123456789",))
    )

    assert_status(messages, 413)

    assert b"parser error" not in messages[-1]["body"]


def test_capacity_limit_and_release():
    async def run():
        started = asyncio.Event()
        release = asyncio.Event()

        async def blocking_app(scope, receive, send):
            started.set()
            await release.wait()
            await echo_app(scope, receive, send)

        guard = make_guard(blocking_app, maximum=1)

        first = asyncio.create_task(invoke(guard))

        try:
            await asyncio.wait_for(
                started.wait(), timeout=5
            )

            assert guard.capacity.active == 1

            second = await invoke(guard)

            assert_status(second, 429)

            assert (
                b"retry-after", b"1"
            ) in second[0]["headers"]

        finally:
            release.set()
            await first

        assert guard.capacity.active == 0

        third = await invoke(guard)

        assert_status(third, 200)

    asyncio.run(run())


def test_cancellation_releases_capacity():
    async def run():
        started = asyncio.Event()

        async def blocking_app(scope, receive, send):
            started.set()
            await asyncio.Event().wait()

        guard = make_guard(blocking_app, maximum=1)

        task = asyncio.create_task(invoke(guard))

        try:
            await asyncio.wait_for(
                started.wait(), timeout=5
            )

            assert guard.capacity.active == 1

        finally:
            task.cancel()

            with pytest.raises(asyncio.CancelledError):
                await task

        assert guard.capacity.active == 0

    asyncio.run(run())


def test_application_failure_releases_capacity():
    async def failing_app(scope, receive, send):
        raise RuntimeError("application failure")

    guard = make_guard(failing_app)

    with pytest.raises(RuntimeError, match="application failure"):
        asyncio.run(invoke(guard))

    assert guard.capacity.active == 0


def test_disconnect_releases_capacity():
    guard = make_guard()

    messages = asyncio.run(
        invoke(guard, chunks=())
    )

    assert messages == []
    assert guard.capacity.active == 0


@pytest.mark.parametrize(
    "maximum",
    [0, -1, True, 1.5, None],
)
def test_invalid_capacity(maximum):
    with pytest.raises(ValueError):
        UploadCapacity(maximum)


def test_capacity_underflow_rejected():
    capacity = UploadCapacity(1)

    with pytest.raises(RuntimeError):
        capacity.release()


def test_capacity_exact_boundary():
    capacity = UploadCapacity(2)

    assert capacity.acquire()
    assert capacity.acquire()
    assert not capacity.acquire()
    assert capacity.active == 2

    capacity.release()

    assert capacity.acquire()

    capacity.release()
    capacity.release()

    assert capacity.active == 0


@pytest.mark.parametrize(
    "limits",
    [
        {"invalid-path": 8},
        {"/logs/analyze": 0},
        {"/logs/analyze": -1},
        {"/logs/analyze": True},
        {"/logs/analyze": "8"},
    ],
)
def test_invalid_request_limits(limits):
    with pytest.raises(ValueError):
        UploadGuardMiddleware(
            echo_app,
            limits=limits,
        )


def test_limits_are_copied_and_immutable():
    original = {"/logs/analyze": 8}

    guard = UploadGuardMiddleware(
        echo_app,
        limits=original,
    )

    original["/logs/analyze"] = 100

    assert guard.limits["/logs/analyze"] == 8

    with pytest.raises(TypeError):
        guard.limits["/logs/analyze"] = 100