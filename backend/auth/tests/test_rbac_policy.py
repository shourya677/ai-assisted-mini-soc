"""Regression tests for centralized SOC authorization."""

from types import SimpleNamespace

import pytest
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

from backend.auth.http_dependencies import (
    require_authenticated_session,
)
from backend.auth.permissions import (
    Permission,
    ROLE_PERMISSIONS,
    get_role_permissions,
    has_permission,
)
from backend.auth.rbac_dependencies import require_permission


# Independent expected policy: do not derive expected values
# from the implementation being tested.

EXPECTED_READ = {
    "dashboard:read",
    "alerts:read",
    "incidents:read",
    "ml:read",
}

EXPECTED_WRITE = {
    "alerts:acknowledge",
    "alerts:resolve",
    "incidents:update",
    "logs:upload",
    "logs:analyze",
    "ml:analyze",
}

EXPECTED_ADMIN = {
    "users:manage",
    "audit:read",
}

EXPECTED_POLICY = {
    "ADMIN": EXPECTED_READ | EXPECTED_WRITE | EXPECTED_ADMIN,
    "ANALYST": EXPECTED_READ | EXPECTED_WRITE,
    "VIEWER": EXPECTED_READ,
}


@pytest.mark.parametrize("role", tuple(EXPECTED_POLICY))
@pytest.mark.parametrize("permission", tuple(Permission))
def test_complete_permission_matrix(role, permission):
    assert has_permission(role, permission) is (
        permission.value in EXPECTED_POLICY[role]
    )


@pytest.mark.parametrize("role", tuple(EXPECTED_POLICY))
def test_exact_role_permission_set(role):
    assert {
        permission.value
        for permission in get_role_permissions(role)
    } == EXPECTED_POLICY[role]


@pytest.mark.parametrize(
    "role",
    [
        "",
        "admin",
        "ROOT",
        "SUPERADMIN",
        "ADMIN ",
        " ADMIN",
        "VIEWER\n",
        None,
        1,
        [],
        {},
    ],
)
def test_unknown_roles_are_denied(role):
    assert get_role_permissions(role) == frozenset()

    for permission in Permission:
        assert has_permission(role, permission) is False


@pytest.mark.parametrize(
    "permission",
    [
        None,
        "",
        "alerts:read",
        "unknown:permission",
        1,
        [],
        {},
    ],
)
def test_invalid_permission_is_denied(permission):
    assert has_permission("ADMIN", permission) is False


def test_permission_inventory_is_complete():
    assert {permission.value for permission in Permission} == (
        EXPECTED_READ | EXPECTED_WRITE | EXPECTED_ADMIN
    )


def test_role_mapping_is_immutable():
    with pytest.raises(TypeError):
        ROLE_PERMISSIONS["VIEWER"] = ROLE_PERMISSIONS["ADMIN"]


@pytest.mark.parametrize("role", tuple(EXPECTED_POLICY))
def test_role_permission_set_is_immutable(role):
    assert isinstance(get_role_permissions(role), frozenset)


@pytest.mark.parametrize(
    "permission",
    [None, "", "alerts:read", "unknown", 1],
)
def test_invalid_dependency_configuration_fails_closed(permission):
    with pytest.raises(ValueError):
        require_permission(permission)


@pytest.mark.parametrize("role", tuple(EXPECTED_POLICY))
@pytest.mark.parametrize("permission", tuple(Permission))
def test_http_permission_matrix(role, permission):
    app = FastAPI()

    app.state.executions = 0

    identity = SimpleNamespace(
        user_id=1,
        username="synthetic-user",
        role=role,
    )

    app.dependency_overrides[
        require_authenticated_session
    ] = lambda: identity

    @app.post("/protected")
    def protected(
        authenticated=Depends(require_permission(permission)),
    ):
        app.state.executions += 1
        return {"role": authenticated.role}

    with TestClient(app) as client:
        response = client.post("/protected")

    allowed = permission.value in EXPECTED_POLICY[role]

    assert response.status_code == (200 if allowed else 403)
    assert app.state.executions == (1 if allowed else 0)

    if allowed:
        assert response.json() == {"role": role}
    else:
        assert response.json() == {
            "detail": (
                "You do not have permission to perform this operation."
            )
        }
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["pragma"] == "no-cache"


@pytest.mark.parametrize("status", [401, 403, 503])
def test_authentication_failure_prevents_authorization(status):
    app = FastAPI()

    app.state.executions = 0

    def reject_authentication():
        raise HTTPException(
            status_code=status,
            detail="Synthetic authentication failure.",
        )

    app.dependency_overrides[
        require_authenticated_session
    ] = reject_authentication

    @app.post("/protected")
    def protected(
        authenticated=Depends(
            require_permission(Permission.ALERTS_RESOLVE)
        ),
    ):
        app.state.executions += 1
        return {"status": "executed"}

    with TestClient(app) as client:
        response = client.post("/protected")

    assert response.status_code == status
    assert app.state.executions == 0


def test_unknown_identity_role_is_denied_over_http():
    app = FastAPI()

    app.dependency_overrides[
        require_authenticated_session
    ] = lambda: SimpleNamespace(role="UNKNOWN")

    @app.get("/protected")
    def protected(
        authenticated=Depends(
            require_permission(Permission.ALERTS_READ)
        ),
    ):
        pytest.fail("Unauthorized endpoint executed.")

    with TestClient(app) as client:
        response = client.get("/protected")

    assert response.status_code == 403


def test_authorization_preserves_authenticated_identity():
    identity = SimpleNamespace(
        user_id=42,
        username="synthetic-admin",
        role="ADMIN",
    )

    authorize = require_permission(Permission.ALERTS_READ)

    assert authorize(identity) is identity


def test_client_supplied_role_cannot_override_identity():
    app = FastAPI()

    app.dependency_overrides[
        require_authenticated_session
    ] = lambda: SimpleNamespace(role="VIEWER")

    @app.post("/protected")
    def protected(
        authenticated=Depends(
            require_permission(Permission.USERS_MANAGE)
        ),
    ):
        pytest.fail("Unauthorized endpoint executed.")

    with TestClient(app) as client:
        response = client.post(
            "/protected?role=ADMIN",
            headers={"X-Role": "ADMIN"},
            json={"role": "ADMIN"},
        )

    assert response.status_code == 403
