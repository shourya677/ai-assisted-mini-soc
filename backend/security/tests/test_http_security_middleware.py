import pytest

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient

from backend.auth.http_config import HttpAuthConfig
from backend.security.http_security import (
    HttpSecurityMiddleware,
    LoginRateLimiter,
    LOGIN_BODY_LIMIT,
    CLIENT_LIMIT,
    GLOBAL_LIMIT,
)


def make_client(production=False):
    app = FastAPI()

    origin = (
        "https://soc.example.com"
        if production else "http://testserver"
    )

    config = HttpAuthConfig(
        environment="production" if production else "testing",
        trusted_origins=(origin,),
    )

    @app.get("/health")
    async def health():
        return {"status": "ok"}

    @app.post("/auth/login")
    async def login(request: Request):
        return {"size": len(await request.body())}

    app.add_middleware(
        HttpSecurityMiddleware,
        config=config,
    )

    return TestClient(
        app,
        base_url=origin,
    )


@pytest.mark.parametrize(
    "header,value",
    [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
        ("Cache-Control", "no-store"),
        (
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=()",
        ),
    ],
)
def test_security_headers(header, value):
    response = make_client().get("/health")
    assert response.status_code == 200
    assert response.headers[header] == value


def test_trusted_origin():
    response = make_client().get(
        "/health",
        headers={"Origin": "http://testserver"},
    )
    assert response.headers[
        "access-control-allow-origin"
    ] == "http://testserver"

    assert response.headers[
        "access-control-allow-credentials"
    ] == "true"


def test_untrusted_origin():
    response = make_client().get(
        "/health",
        headers={"Origin": "https://untrusted.example"},
    )
    assert "access-control-allow-origin" not in response.headers


def test_allowed_preflight():
    response = make_client().options(
        "/auth/login",
        headers={
            "Origin": "http://testserver",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "content-type",
        },
    )
    assert response.status_code == 200


@pytest.mark.parametrize(
    "method,header",
    [
        ("DELETE", "content-type"),
        ("POST", "x-forged-role"),
    ],
)
def test_rejected_preflight(method, header):
    response = make_client().options(
        "/auth/login",
        headers={
            "Origin": "http://testserver",
            "Access-Control-Request-Method": method,
            "Access-Control-Request-Headers": header,
        },
    )
    assert response.status_code == 400


def test_body_replayed():
    response = make_client().post(
        "/auth/login",
        content=b"hello",
    )
    assert response.json() == {"size": 5}


def test_exact_body_limit():
    response = make_client().post(
        "/auth/login",
        content=b"x" * LOGIN_BODY_LIMIT,
    )
    assert response.status_code == 200


def test_oversized_body():
    response = make_client().post(
        "/auth/login",
        content=b"x" * (LOGIN_BODY_LIMIT + 1),
    )
    assert response.status_code == 413


def test_streamed_oversized_body():
    def chunks():
        yield b"x" * 4096
        yield b"x" * 4096
        yield b"x"

    response = make_client().post(
        "/auth/login",
        content=chunks(),
    )
    assert response.status_code == 413


def test_invalid_declared_length():
    response = make_client().post(
        "/auth/login",
        content=b"abc",
        headers={"Content-Length": "invalid"},
    )
    assert response.status_code == 400


def test_length_mismatch():
    response = make_client().post(
        "/auth/login",
        content=b"abc",
        headers={"Content-Length": "2"},
    )
    assert response.status_code == 400


def test_login_throttling():
    client = make_client()

    for _ in range(CLIENT_LIMIT):
        assert client.post(
            "/auth/login", content=b"x"
        ).status_code == 200

    response = client.post("/auth/login", content=b"x")

    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) > 0
    assert response.headers["Cache-Control"] == "no-store"


def test_other_routes_not_throttled():
    client = make_client()

    for _ in range(CLIENT_LIMIT + 2):
        client.post("/auth/login", content=b"x")

    assert client.get("/health").status_code == 200


def test_rate_limit_expiry():
    now = [100.0]
    limiter = LoginRateLimiter(clock=lambda: now[0])

    for _ in range(CLIENT_LIMIT):
        assert limiter.admit("client-a") is None

    assert limiter.admit("client-a") == 60

    now[0] += 60

    assert limiter.admit("client-a") is None


def test_independent_clients():
    limiter = LoginRateLimiter()

    for _ in range(CLIENT_LIMIT):
        assert limiter.admit("client-a") is None

    assert limiter.admit("client-a") is not None
    assert limiter.admit("client-b") is None


def test_global_limit():
    limiter = LoginRateLimiter()

    for index in range(GLOBAL_LIMIT):
        assert limiter.admit(str(index)) is None

    assert limiter.admit("additional-client") is not None


def test_production_hsts():
    response = make_client(production=True).get("/health")
    assert response.status_code == 200
    assert response.headers[
        "Strict-Transport-Security"
    ] == "max-age=31536000"


def test_development_no_hsts():
    response = make_client().get("/health")
    assert "Strict-Transport-Security" not in response.headers


def test_production_rejects_http():
    response = make_client(production=True).get(
        "http://soc.example.com/health"
    )
    assert response.status_code == 400
    assert response.json()["detail"] == "HTTPS is required."
