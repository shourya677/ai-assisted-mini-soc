
"""Secure HTTP authentication endpoints for Mini SOC."""

import sqlite3

from backend.security.audit_service import (
    AuditEvent,
    try_record_audit_event,
)

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    Response,
)

from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute

from starlette.responses import JSONResponse

from backend.auth.authentication_service import (
    AuthenticationError,
    authenticate,
    login,
    logout,
)

from backend.auth.crypto_guard import (
    CryptoCapacityError,
)

from backend.auth.password_service import (
    PasswordServiceError,
)

from backend.auth.session_service import (
    SessionIdentity,
    SessionServiceError,
    get_public_identity,
)

from backend.auth.startup_service import (
    StartupState,
)

from backend.auth.http_cookies import (
    CookieSecurityError,
    apply_authentication_headers,
    set_authentication_cookies,
    clear_authentication_cookies,
)

from backend.auth.http_credentials import (
    CredentialExtractionError,
    extract_request_credentials,
)

from backend.auth.http_dependencies import (
    require_authenticated_session,
    require_login_origin,
)

from backend.auth.http_schemas import (
    LoginRequest,
    LoginResponse,
    AuthenticatedUserResponse,
    LogoutResponse,
)


# ============================================================
# SAFE AUTHENTICATION RESPONSES
# ============================================================


AUTH_RESPONSE_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
}


def authentication_http_error(
    status_code: int,
    detail: str,
    *,
    retry_after: int | None = None,
) -> HTTPException:
    """Construct an authentication error without internal details."""

    headers = dict(AUTH_RESPONSE_HEADERS)

    if retry_after is not None:

        headers["Retry-After"] = str(retry_after)

    return HTTPException(
        status_code=status_code,
        detail=detail,
        headers=headers,
    )


def service_unavailable() -> HTTPException:

    return authentication_http_error(
        503,
        "Authentication service is temporarily unavailable.",
    )


# ============================================================
# ROUTE-LEVEL VALIDATION ERROR SANITIZATION
# ============================================================


class AuthenticationRoute(APIRoute):
    """Prevent authentication validation errors exposing credentials."""

    def get_route_handler(self):

        original_handler = super().get_route_handler()

        async def secure_handler(request: Request):

            try:

                response = await original_handler(request)

            except RequestValidationError:

                return JSONResponse(
                    status_code=422,
                    content={
                        "detail": "Invalid authentication request."
                    },
                    headers=dict(AUTH_RESPONSE_HEADERS),
                )

            except HTTPException as error:

                headers = dict(error.headers or {})

                headers.update(AUTH_RESPONSE_HEADERS)

                raise HTTPException(
                    status_code=error.status_code,
                    detail=error.detail,
                    headers=headers,
                ) from None

            response.headers["Cache-Control"] = "no-store"

            response.headers["Pragma"] = "no-cache"

            return response

        return secure_handler


# ============================================================
# STARTUP CONFIGURATION
# ============================================================


def get_startup_state(
    request: Request,
) -> StartupState:
    """Require successfully initialized authentication services."""

    state = getattr(
        request.app.state,
        "startup_state",
        None,
    )

    if not isinstance(state, StartupState):

        raise service_unavailable()

    return state


# ============================================================
# AUTHENTICATION ROUTER
# ============================================================


router = APIRouter(
    prefix="/auth",
    tags=["Authentication"],
    route_class=AuthenticationRoute,
)


# ============================================================
# POST /auth/login
# ============================================================


@router.post(
    "/login",
    response_model=LoginResponse,
    status_code=200,
)
def login_endpoint(
    credentials: LoginRequest,
    request: Request,
    response: Response,
    _: None = Depends(require_login_origin),
) -> LoginResponse:
    """Authenticate credentials and issue a new session."""

    state = get_startup_state(request)

    issued_session = None

    completed = False

    try:

        issued_session = login(
            credentials.username,
            credentials.password.get_secret_value(),
            db_path=state.database_path,
        )

        identity = authenticate(
            issued_session.session_token,
            db_path=state.database_path,
            touch=False,
        )

        if identity is None:

            raise service_unavailable()

        public_user = AuthenticatedUserResponse(
            **get_public_identity(identity)
        )

        result = LoginResponse(
            user=public_user,
        )

        set_authentication_cookies(
            response,
            issued_session,
            config=state.http_config,
        )

        request.state.audit_actor_user_id = identity.user_id
        completed = True

        return result

    except AuthenticationError:

        raise authentication_http_error(
            401,
            "Invalid username or password.",
        ) from None

    except CryptoCapacityError:

        raise authentication_http_error(
            503,
            "Authentication processing is temporarily busy.",
            retry_after=1,
        ) from None

    except (
        sqlite3.Error,
        PasswordServiceError,
        SessionServiceError,
        CookieSecurityError,
        ValueError,
        OSError,
    ):

        raise service_unavailable() from None

    finally:

        if issued_session is not None and not completed:

            try:

                logout(
                    issued_session.session_token,
                    db_path=state.database_path,
                )

            except Exception:

                # Best-effort cleanup.
                # Never expose credentials or database details.
                try_record_audit_event(
                    AuditEvent.SECURITY_FAILURE,
                    db_path=state.database_path,
                )


# ============================================================
# GET /auth/me
# ============================================================


@router.get(
    "/me",
    response_model=AuthenticatedUserResponse,
    status_code=200,
)
def current_user_endpoint(
    request: Request,
    response: Response,
    identity: SessionIdentity = Depends(
        require_authenticated_session
    ),
) -> AuthenticatedUserResponse:
    """Return the authenticated user's public identity."""

    state = get_startup_state(request)

    apply_authentication_headers(
        response,
        config=state.http_config,
    )

    return AuthenticatedUserResponse(
        **get_public_identity(identity)
    )


# ============================================================
# POST /auth/logout
# ============================================================


@router.post(
    "/logout",
    response_model=LogoutResponse,
    status_code=200,
)
def logout_endpoint(
    request: Request,
    response: Response,
    identity: SessionIdentity = Depends(
        require_authenticated_session
    ),
) -> LogoutResponse:
    """Revoke the authenticated session and remove its cookies."""

    state = get_startup_state(request)

    try:

        credentials = extract_request_credentials(
            request,
            config=state.http_config,
        )

    except CredentialExtractionError:

        raise authentication_http_error(
            401,
            "Authentication required.",
        ) from None

    if credentials.session_token is None:

        raise authentication_http_error(
            401,
            "Authentication required.",
        )

    try:

        revoked = logout(
            credentials.session_token,
            db_path=state.database_path,
        )

    except (
        sqlite3.Error,
        SessionServiceError,
        ValueError,
        OSError,
    ):

        raise service_unavailable() from None

    if not revoked:

        raise authentication_http_error(
            401,
            "Authentication required.",
        )

    clear_authentication_cookies(
        response,
        config=state.http_config,
    )

    return LogoutResponse()
