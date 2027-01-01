
"""
Unified authentication service for AI-Assisted Mini SOC.

Responsibilities:
- Credential validation
- Secure password verification
- Unknown-account dummy verification
- Authenticated session issuance
- Session identity retrieval
- Session revocation

This module is independent of FastAPI and HTTP.
"""

import threading

from pathlib import Path

from backend.auth import (
    password_service,
    session_service,
    user_repository,
)

from backend.auth.password_policy import (
    PasswordPolicyError,
    validate_login_password,
)

from backend.auth.session_service import (
    IssuedSession,
    SessionIdentity,
)


# ==========================================
# AUTHENTICATION EXCEPTIONS
# ==========================================

class AuthenticationError(RuntimeError):
    """
    Generic authentication rejection.

    Does not disclose whether an account exists,
    is disabled, or has an incorrect password.
    """

    def __init__(self):

        super().__init__(
            "Invalid username or password."
        )


# ==========================================
# DUMMY PASSWORD HASH
# ==========================================

_DUMMY_PASSWORD_HASH: str | None = None

_DUMMY_HASH_LOCK = threading.Lock()


def initialize_authentication_service() -> None:
    """
    Initialize the process-local dummy password hash.

    Future application startup should call this
    before accepting authentication requests.
    """

    global _DUMMY_PASSWORD_HASH

    if _DUMMY_PASSWORD_HASH is not None:

        return

    with _DUMMY_HASH_LOCK:

        if _DUMMY_PASSWORD_HASH is not None:

            return

        from backend.auth.token_service import (
            generate_token,
        )

        synthetic_password = generate_token()

        _DUMMY_PASSWORD_HASH = (
            password_service.hash_password(
                synthetic_password
            )
        )


def _get_dummy_password_hash() -> str:
    """
    Retrieve the process-local dummy password hash.

    Lazy initialization supports standalone service
    usage and isolated testing.
    """

    initialize_authentication_service()

    if _DUMMY_PASSWORD_HASH is None:

        raise RuntimeError(
            "Authentication service initialization failed."
        )

    return _DUMMY_PASSWORD_HASH


# ==========================================
# DATABASE PATH VALIDATION
# ==========================================

def _validate_database_path(
    db_path: str | Path,
) -> Path:
    """
    Require an explicit existing authentication
    database path.

    Prevent accidental fallback to the default
    application database.
    """

    if not isinstance(db_path, (str, Path)):

        raise ValueError(
            "Invalid authentication database path."
        )

    if isinstance(db_path, str) and not db_path.strip():

        raise ValueError(
            "Invalid authentication database path."
        )

    database = Path(db_path).resolve()

    if not database.is_file():

        raise ValueError(
            "Authentication database does not exist."
        )

    return database


# ==========================================
# AUTHENTICATION CONFIGURATION
# ==========================================

def get_authentication_configuration() -> dict:
    """
    Return non-sensitive authentication settings.
    """

    return {
        "password_algorithm": "argon2id",
        "generic_credential_errors": True,
        "dummy_password_verification": True,
        "active_account_required": True,
        "automatic_password_rehash": False,
        "server_side_sessions": True,
        "explicit_database_required": True,
    }


# ==========================================
# CREDENTIAL VERIFICATION AND LOGIN
# ==========================================

def login(
    username: str,
    password: str,
    *,
    db_path: str | Path,
) -> IssuedSession:
    """
    Authenticate credentials and issue a secure session.

    Invalid credentials raise AuthenticationError.

    Operational errors, including cryptographic
    capacity exhaustion, propagate separately.

    Raw session and CSRF tokens are returned only
    through the internal IssuedSession object.
    """

    database = _validate_database_path(db_path)

    try:

        normalized_username = (
            user_repository.normalize_username(
                username
            )
        )

        validated_password = (
            validate_login_password(password)
        )

    except (ValueError, PasswordPolicyError):

        raise AuthenticationError() from None

    credentials = (
        user_repository.get_user_credentials(
            normalized_username,
            db_path=database,
        )
    )

    # Unknown accounts receive an expensive password
    # verification operation rather than an immediate
    # rejection.

    if credentials is None:

        password_service.verify_password(
            validated_password,
            _get_dummy_password_hash(),
        )

        raise AuthenticationError()

    # Verify the stored password even when the
    # account is disabled.

    stored_hash = credentials["password_hash"]

    password_valid = (
        password_service.verify_password(
            validated_password,
            stored_hash,
        )
    )

    if (
        not password_valid
        or not credentials["is_active"]
    ):

        raise AuthenticationError()

    # The repository checks the current password
    # hash and account state inside a transaction.

    try:

        return session_service.issue_session(
            credentials["id"],
            expected_password_hash=stored_hash,
            db_path=database,
        )

    except ValueError as error:

        # Handle the existing repository's specific
        # stale-credential/account-state rejection.
        #
        # Other validation failures remain operational
        # errors and must not be silently swallowed.

        if str(error) == (
            "Account is unavailable or credentials changed."
        ):

            raise AuthenticationError() from None

        raise


# ==========================================
# SESSION AUTHENTICATION
# ==========================================

def authenticate(
    session_token: str,
    *,
    db_path: str | Path,
    touch: bool = False,
) -> SessionIdentity | None:
    """
    Resolve a valid session into its internal identity.

    Session activity is not refreshed automatically.
    Future HTTP authorization and CSRF checks must
    complete before refreshing session activity.
    """

    database = _validate_database_path(db_path)

    return session_service.authenticate_session(
        session_token,
        db_path=database,
        touch=touch,
    )


# ==========================================
# PUBLIC SESSION IDENTITY
# ==========================================

def get_current_user(
    session_token: str,
    *,
    db_path: str | Path,
    touch: bool = False,
) -> dict | None:
    """
    Return only the approved public identity fields.

    Never return password hashes, session tokens
    or CSRF token hashes.
    """

    identity = authenticate(
        session_token,
        db_path=db_path,
        touch=touch,
    )

    if identity is None:

        return None

    return session_service.get_public_identity(
        identity
    )


# ==========================================
# LOGOUT
# ==========================================

def logout(
    session_token: str,
    *,
    db_path: str | Path,
) -> bool:
    """
    Revoke a session immediately.

    Returns False when the token is invalid,
    unknown or already revoked.

    Future HTTP logout routes must enforce
    session-bound CSRF protection.
    """

    database = _validate_database_path(db_path)

    return session_service.revoke_session(
        session_token,
        db_path=database,
    )
