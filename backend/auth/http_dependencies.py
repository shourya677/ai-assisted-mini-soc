"""Reusable FastAPI authentication and CSRF dependencies."""

import sqlite3

from fastapi import HTTPException, Request

from backend.auth.authentication_service import authenticate

from backend.auth.csrf_service import (
    CsrfProtectionError,
    enforce_login_origin,
    enforce_session_csrf,
    requires_csrf_protection,
)

from backend.auth.http_credentials import (
    CredentialExtractionError,
    extract_session_token,
    extract_csrf_token,
    extract_origin,
)

from backend.auth.session_service import (
    SessionIdentity,
    SessionServiceError,
)

from backend.auth.startup_service import StartupState


SECURITY_RESPONSE_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}


def _security_exception(
    status_code: int,
    detail: str,
) -> HTTPException:

    return HTTPException(
        status_code=status_code,
        detail=detail,
        headers=dict(SECURITY_RESPONSE_HEADERS),
    )


def _unauthorized() -> HTTPException:

    return _security_exception(
        401,
        "Authentication required.",
    )


def _forbidden() -> HTTPException:

    return _security_exception(
        403,
        "Request security validation failed.",
    )


def _unavailable() -> HTTPException:

    return _security_exception(
        503,
        "Authentication service is temporarily unavailable.",
    )


def get_startup_state(
    request: Request,
) -> StartupState:
    """Retrieve initialized application security configuration."""

    state = getattr(
        request.app.state,
        "startup_state",
        None,
    )

    if not isinstance(state, StartupState):

        raise _unavailable()

    return state


def require_login_origin(
    request: Request,
) -> None:
    """Validate the Origin of a login request."""

    state = get_startup_state(request)

    try:

        origin = extract_origin(request)

        enforce_login_origin(
            origin=origin,
            trusted_origins=(
                state.http_config.trusted_origins
            ),
        )

    except (
        CredentialExtractionError,
        CsrfProtectionError,
    ):

        request.state.audit_csrf_rejected = True
        raise _forbidden() from None


def _authenticate_token(
    token: str,
    *,
    state: StartupState,
    touch: bool,
) -> SessionIdentity:
    """Authenticate without exposing internal database errors."""

    try:

        identity = authenticate(
            token,
            db_path=state.database_path,
            touch=touch,
        )

    except (
        sqlite3.Error,
        SessionServiceError,
        OSError,
        ValueError,
    ):

        raise _unavailable() from None

    if identity is None:

        raise _unauthorized()

    if not isinstance(identity, SessionIdentity):

        raise _unavailable()

    return identity


def _enforce_request_csrf(
    request: Request,
    identity: SessionIdentity,
    *,
    state: StartupState,
) -> None:
    """Enforce CSRF validation before refreshing session activity."""

    try:

        if not requires_csrf_protection(
            request.method
        ):

            return

        csrf_token = extract_csrf_token(
            request,
            config=state.http_config,
        )

        origin = extract_origin(request)

        enforce_session_csrf(
            request.method,
            origin=origin,
            csrf_token=csrf_token,
            identity=identity,
            trusted_origins=(
                state.http_config.trusted_origins
            ),
        )

    except (
        CredentialExtractionError,
        CsrfProtectionError,
    ):

        request.state.audit_csrf_rejected = True
        raise _forbidden() from None


def require_authenticated_session(
    request: Request,
) -> SessionIdentity:
    """Authenticate and validate CSRF for a protected request.

    This is intentionally synchronous so FastAPI can execute
    blocking SQLite operations in its worker thread pool.
    """

    state = get_startup_state(request)

    try:

        token = extract_session_token(
            request,
            config=state.http_config,
        )

    except CredentialExtractionError:

        raise _unauthorized() from None

    if token is None:

        raise _unauthorized()

    # First authenticate without extending the idle lifetime.

    identity = _authenticate_token(
        token,
        state=state,
        touch=False,
    )

    # Invalid CSRF requests must not refresh session activity.

    _enforce_request_csrf(
        request,
        identity,
        state=state,
    )

    # Revalidate and refresh the active session.

    refreshed = _authenticate_token(
        token,
        state=state,
        touch=True,
    )

    if (
        refreshed.session_id != identity.session_id
        or refreshed.user_id != identity.user_id
        or refreshed.csrf_token_hash
            != identity.csrf_token_hash
        or refreshed.role != identity.role
    ):

        raise _unauthorized()

    request.state.audit_actor_user_id = refreshed.user_id
    return refreshed
