"""Verify permission enforcement on the actual Mini SOC routes."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from backend.api import app
from backend.auth.http_dependencies import (
    require_authenticated_session,
)


EXPECTED_ROUTES = {
    ("GET", "/audit/events"): "AUDIT_READ",
    ("POST", "/logs/upload"): "LOGS_UPLOAD",
    ("POST", "/logs/analyze"): "LOGS_ANALYZE",
    ("POST", "/ml-detection/analyze"): "ML_ANALYZE",
    ("GET", "/alerts"): "ALERTS_READ",
    ("GET", "/alerts/stats"): "ALERTS_READ",
    ("GET", "/alerts/{alert_id}"): "ALERTS_READ",
    ("POST", "/alerts/{alert_id}/acknowledge"):
        "ALERTS_ACKNOWLEDGE",
    ("POST", "/alerts/{alert_id}/resolve"):
        "ALERTS_RESOLVE",
    ("GET", "/incidents"): "INCIDENTS_READ",
    ("GET", "/incidents/{incident_id}"): "INCIDENTS_READ",
    ("PATCH", "/incidents/{incident_id}/status"):
        "INCIDENTS_UPDATE",
    ("GET", "/ml-alerts"): "ML_READ",
    ("GET", "/ml-alerts/stats"): "ML_READ",
    ("GET", "/ml-alerts/{alert_id}"): "ML_READ",
}

PUBLIC_ROUTES = {
    ("GET", "/"),
    ("GET", "/health"),
}

WRITE_ROUTES = [
    route for route in EXPECTED_ROUTES
    if route[0] != "GET"
]

READ_ROUTES = [
    route for route in EXPECTED_ROUTES
    if route[0] == "GET"
]


def api_source_routes():
    source = (
        Path(__file__).resolve().parents[2] / "api.py"
    ).read_text(encoding="utf-8")

    tree = ast.parse(source)
    routes = {}

    for node in tree.body:
        if not isinstance(
            node, (ast.FunctionDef, ast.AsyncFunctionDef)
        ):
            continue

        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue

            func = decorator.func

            if not isinstance(func, ast.Attribute):
                continue

            if not isinstance(func.value, ast.Name):
                continue

            if func.value.id != "app":
                continue

            if func.attr not in {
                "get", "post", "patch",
                "put", "delete", "head", "options",
            }:
                continue

            path = ast.literal_eval(decorator.args[0])
            key = (func.attr.upper(), path)

            assert key not in routes

            routes[key] = decorator

    return routes


def request_arguments(method, path):
    url = (
        path.replace("{alert_id}", "1")
        .replace("{incident_id}", "1")
    )

    kwargs = {}

    if path == "/logs/upload":
        kwargs["files"] = {
            "file": (
                "synthetic.log",
                b"LOGIN_FAILED user=test ip=192.0.2.1",
                "text/plain",
            )
        }

    elif path == "/logs/analyze":
        kwargs["files"] = {
            "file": (
                "synthetic.log",
                b"LOGIN_FAILED user=test ip=192.0.2.1",
                "text/plain",
            )
        }

    elif path == "/ml-detection/analyze":
        kwargs["files"] = {
            "file": (
                "synthetic.csv",
                b"timestamp,user,computer\n",
                "text/csv",
            )
        }

    elif method == "PATCH":
        kwargs["json"] = {"status": "RESOLVED"}

    return url, kwargs


@pytest.fixture
def client():
    previous = dict(app.dependency_overrides)

    # Do not enter the TestClient lifespan context.
    # These tests must not initialize the live database.
    test_client = TestClient(app)

    try:
        yield test_client
    finally:
        test_client.close()
        app.dependency_overrides.clear()
        app.dependency_overrides.update(previous)


def use_role(role):
    app.dependency_overrides[
        require_authenticated_session
    ] = lambda: SimpleNamespace(
        user_id=1,
        username="synthetic-rbac-user",
        role=role,
    )


def test_complete_soc_route_inventory():
    assert set(api_source_routes()) == (
        set(EXPECTED_ROUTES) | PUBLIC_ROUTES
    )


@pytest.mark.parametrize(
    "route,permission",
    list(EXPECTED_ROUTES.items()),
)
def test_exact_route_permission(route, permission):
    decorator = api_source_routes()[route]

    dependencies = [
        keyword.value
        for keyword in decorator.keywords
        if keyword.arg == "dependencies"
    ]

    assert len(dependencies) == 1

    expected = ast.parse(
        "[_soc_auth_depends("
        "_soc_require_permission("
        f"_soc_permission.{permission}"
        "))]",
        mode="eval",
    ).body

    assert ast.dump(dependencies[0]) == ast.dump(expected)


@pytest.mark.parametrize("route", sorted(PUBLIC_ROUTES))
def test_public_route_has_no_authorization_dependency(route):
    decorator = api_source_routes()[route]

    assert not any(
        keyword.arg == "dependencies"
        for keyword in decorator.keywords
    )


@pytest.mark.parametrize("method,path", WRITE_ROUTES)
def test_viewer_cannot_execute_mutation(client, method, path):
    use_role("VIEWER")

    url, kwargs = request_arguments(method, path)

    response = client.request(method, url, **kwargs)

    assert response.status_code == 403
    assert response.json() == {
        "detail": (
            "You do not have permission to perform this operation."
        )
    }

    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("method,path", list(EXPECTED_ROUTES))
def test_unknown_role_is_denied(client, method, path):
    use_role("UNKNOWN")

    url, kwargs = request_arguments(method, path)

    response = client.request(method, url, **kwargs)

    assert response.status_code == 403


@pytest.mark.parametrize("method,path", list(EXPECTED_ROUTES))
def test_authentication_is_still_required(client, method, path):
    def reject_authentication():
        raise HTTPException(
            status_code=401,
            detail="Authentication required.",
        )

    app.dependency_overrides[
        require_authenticated_session
    ] = reject_authentication

    url, kwargs = request_arguments(method, path)

    response = client.request(method, url, **kwargs)

    assert response.status_code == 401


@pytest.mark.parametrize("method,path", WRITE_ROUTES)
def test_forged_role_header_does_not_grant_access(
    client, method, path
):
    use_role("VIEWER")

    url, kwargs = request_arguments(method, path)

    response = client.request(
        method,
        url,
        headers={"X-Role": "ADMIN"},
        params={"role": "ADMIN"},
        **kwargs,
    )

    assert response.status_code == 403


@pytest.mark.parametrize("method,path", sorted(PUBLIC_ROUTES))
def test_public_routes_remain_accessible(client, method, path):
    def reject_authentication():
        raise AssertionError(
            "Public endpoint unexpectedly requires authentication."
        )

    app.dependency_overrides[
        require_authenticated_session
    ] = reject_authentication

    response = client.request(method, path)

    assert response.status_code == 200
