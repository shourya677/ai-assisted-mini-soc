
"""
Secure server-side authentication session service.

Session issuance must only be called after successful
credential verification by the authentication service.

Raw session and CSRF tokens must never be persisted
or included in application logs.
"""

from dataclasses import dataclass, field
from pathlib import Path

from backend.auth import session_repository

from backend.auth.password_service import (
    validate_encoded_hash,
)

from backend.auth.token_service import (
    InvalidTokenError,
    generate_token_pair,
    hash_token,
    verify_token,
)

from backend.auth.user_repository import (
    validate_user_id,
)


# ==========================================
# EXCEPTIONS
# ==========================================

class SessionServiceError(RuntimeError):
    """Session service operation failed."""


# ==========================================
# SESSION DATA MODELS
# ==========================================

@dataclass(frozen=True, slots=True)
class IssuedSession:
    """
    Newly issued session credentials.

    Raw tokens are excluded from repr().
    """

    session_id: int

    user_id: int

    created_at: int

    expires_at: int

    session_token: str = field(repr=False)

    csrf_token: str = field(repr=False)


@dataclass(frozen=True, slots=True)
class SessionIdentity:
    """
    Authenticated identity and session metadata.

    The CSRF digest is internal security metadata.
    Do not serialize this object directly to clients.
    """

    session_id: int

    user_id: int

    username: str

    role: str

    created_at: int

    last_seen_at: int

    expires_at: int

    csrf_token_hash: str = field(repr=False)


# ==========================================
# DATABASE PATH VALIDATION
# ==========================================

def _validate_database_path(
    db_path: str | Path,
) -> Path:
    """
    Require an explicit existing database file.

    Prevent accidental fallback to the default
    application database.
    """

    if not isinstance(db_path, (str, Path)):

        raise ValueError(
            "An explicit authentication database "
            "path is required."
        )

    if isinstance(db_path, str) and not db_path.strip():

        raise ValueError(
            "An explicit authentication database "
            "path is required."
        )

    path = Path(db_path).resolve()

    if not path.is_file():

        raise ValueError(
            "Authentication database does not exist."
        )

    return path


# ==========================================
# SESSION CONFIGURATION
# ==========================================

def get_session_configuration() -> dict:

    return {
        "idle_timeout_seconds":
            session_repository.SESSION_IDLE_TIMEOUT,

        "absolute_timeout_seconds":
            session_repository.SESSION_ABSOLUTE_TIMEOUT,

        "token_storage": "sha256",

        "server_side_sessions": True,
    }


# ==========================================
# SESSION ISSUANCE
# ==========================================

def issue_session(
    user_id: int,
    *,
    expected_password_hash: str,
    db_path: str | Path,
) -> IssuedSession:
    """
    Issue a session for an already verified user.

    The expected password hash is checked again
    atomically by the repository to reject stale
    credentials.

    This function does not verify a plaintext password.
    """

    database = _validate_database_path(db_path)

    validate_user_id(user_id)

    validated_hash = validate_encoded_hash(
        expected_password_hash
    )

    session_pair = generate_token_pair()

    csrf_pair = generate_token_pair()

    if session_pair.token_hash == csrf_pair.token_hash:

        raise SessionServiceError(
            "Independent session tokens could not "
            "be generated."
        )

    record = session_repository.create_session(
        user_id,
        session_pair.token_hash,
        csrf_pair.token_hash,
        db_path=database,
        expected_password_hash=validated_hash,
    )

    return IssuedSession(
        session_id=record["id"],
        user_id=record["user_id"],
        created_at=record["created_at"],
        expires_at=record["expires_at"],
        session_token=session_pair.token,
        csrf_token=csrf_pair.token,
    )


# ==========================================
# SESSION VALIDATION
# ==========================================

def authenticate_session(
    session_token: str,
    *,
    db_path: str | Path,
    touch: bool = False,
) -> SessionIdentity | None:
    """
    Resolve an active session from its raw token.

    By default, validation does not extend the idle
    expiration window.

    Only accepted authenticated requests should
    explicitly request an activity update.
    """

    database = _validate_database_path(db_path)

    if type(touch) is not bool:

        raise ValueError(
            "Invalid session activity option."
        )

    try:

        token_hash = hash_token(session_token)

    except InvalidTokenError:

        return None

    record = session_repository.get_active_session(
        token_hash,
        db_path=database,
        touch=touch,
    )

    if record is None:

        return None

    return SessionIdentity(
        session_id=record["session_id"],
        user_id=record["user_id"],
        username=record["username"],
        role=record["role"],
        created_at=record["created_at"],
        last_seen_at=record["last_seen_at"],
        expires_at=record["expires_at"],
        csrf_token_hash=record["csrf_token_hash"],
    )


# ==========================================
# PUBLIC IDENTITY REPRESENTATION
# ==========================================

def get_public_identity(
    identity: SessionIdentity,
) -> dict:
    """
    Explicit allowlist for public identity data.

    Never expose session or CSRF digests.
    """

    if not isinstance(identity, SessionIdentity):

        raise ValueError(
            "Invalid session identity."
        )

    return {
        "user_id": identity.user_id,
        "username": identity.username,
        "role": identity.role,
        "expires_at": identity.expires_at,
    }


# ==========================================
# SESSION-BOUND CSRF TOKEN CHECK
# ==========================================

def verify_session_csrf(
    identity: SessionIdentity,
    csrf_token: str,
) -> bool:
    """
    Verify a CSRF token against a resolved session.

    The caller must obtain a fresh active identity
    before performing authorization and CSRF checks.
    """

    if not isinstance(identity, SessionIdentity):

        return False

    return verify_token(
        csrf_token,
        identity.csrf_token_hash,
    )


# ==========================================
# INDIVIDUAL SESSION REVOCATION
# ==========================================

def revoke_session(
    session_token: str,
    *,
    db_path: str | Path,
) -> bool:
    """
    Revoke a session using its raw token.

    Invalid or unknown tokens return False.
    """

    database = _validate_database_path(db_path)

    try:

        token_hash = hash_token(session_token)

    except InvalidTokenError:

        return False

    return session_repository.revoke_session(
        token_hash,
        db_path=database,
    )


# ==========================================
# ACCOUNT-WIDE SESSION REVOCATION
# ==========================================

def revoke_user_sessions(
    user_id: int,
    *,
    db_path: str | Path,
) -> int:
    """
    Revoke all unrevoked sessions for a user.

    Authorization must be enforced by the caller.
    """

    database = _validate_database_path(db_path)

    validate_user_id(user_id)

    return session_repository.revoke_all_user_sessions(
        user_id,
        db_path=database,
    )


# ==========================================
# EXPIRED SESSION CLEANUP
# ==========================================

def cleanup_sessions(
    *,
    db_path: str | Path,
) -> int:
    """Delete sessions that have expired."""

    database = _validate_database_path(db_path)

    return session_repository.cleanup_expired_sessions(
        db_path=database,
    )
