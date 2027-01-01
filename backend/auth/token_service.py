
"""
Cryptographically secure authentication token utilities.

Raw tokens must never be persisted in the database or
included in application logs.

Only SHA-256 token digests are stored by repositories.
"""

import base64
import binascii
import hashlib
import hmac
import re
import secrets

from dataclasses import dataclass, field


# ==========================================
# TOKEN CONFIGURATION
# ==========================================

TOKEN_BYTES = 32

TOKEN_ENTROPY_BITS = TOKEN_BYTES * 8

TOKEN_LENGTH = 43

TOKEN_HASH_LENGTH = 64


TOKEN_PATTERN = re.compile(
    r"[A-Za-z0-9_-]{43}",
    re.ASCII,
)

TOKEN_HASH_PATTERN = re.compile(
    r"[0-9a-f]{64}",
    re.ASCII,
)


# ==========================================
# EXCEPTIONS
# ==========================================

class InvalidTokenError(ValueError):
    """Raised when a token or token digest is invalid."""


# ==========================================
# TOKEN PAIR
# ==========================================

@dataclass(frozen=True, slots=True)
class TokenPair:
    """
    Authentication token and its corresponding digest.

    Both fields are excluded from the default repr
    to reduce accidental exposure.
    """

    token: str = field(repr=False)

    token_hash: str = field(repr=False)


# ==========================================
# CONFIGURATION INFORMATION
# ==========================================

def get_token_configuration() -> dict:

    return {
        "entropy_bits": TOKEN_ENTROPY_BITS,
        "random_bytes": TOKEN_BYTES,
        "token_length": TOKEN_LENGTH,
        "encoding": "base64url",
        "hash_algorithm": "sha256",
        "hash_length": TOKEN_HASH_LENGTH,
    }


# ==========================================
# RAW TOKEN VALIDATION
# ==========================================

def validate_token(token: str) -> str:
    """
    Validate a canonical URL-safe Base64 token.

    Reject incorrect lengths, invalid characters,
    padding and noncanonical Base64 representations.
    """

    if not isinstance(token, str):

        raise InvalidTokenError(
            "Invalid authentication token."
        )

    if TOKEN_PATTERN.fullmatch(token) is None:

        raise InvalidTokenError(
            "Invalid authentication token."
        )

    try:

        decoded = base64.b64decode(
            token + "=",
            altchars=b"-_",
            validate=True,
        )

    except (ValueError, binascii.Error):

        raise InvalidTokenError(
            "Invalid authentication token."
        ) from None

    if len(decoded) != TOKEN_BYTES:

        raise InvalidTokenError(
            "Invalid authentication token."
        )

    canonical = (
        base64.urlsafe_b64encode(decoded)
        .decode("ascii")
        .rstrip("=")
    )

    if not hmac.compare_digest(
        canonical,
        token,
    ):

        raise InvalidTokenError(
            "Invalid authentication token."
        )

    return token


# ==========================================
# TOKEN DIGEST VALIDATION
# ==========================================

def validate_token_hash(token_hash: str) -> str:

    if not isinstance(token_hash, str):

        raise InvalidTokenError(
            "Invalid authentication token digest."
        )

    if TOKEN_HASH_PATTERN.fullmatch(
        token_hash
    ) is None:

        raise InvalidTokenError(
            "Invalid authentication token digest."
        )

    return token_hash


# ==========================================
# TOKEN GENERATION
# ==========================================

def generate_token() -> str:
    """Generate a 256-bit cryptographically secure token."""

    token = secrets.token_urlsafe(
        TOKEN_BYTES
    )

    return validate_token(token)


# ==========================================
# TOKEN HASHING
# ==========================================

def hash_token(token: str) -> str:
    """Calculate the SHA-256 digest of a valid token."""

    validated = validate_token(token)

    return hashlib.sha256(
        validated.encode("ascii")
    ).hexdigest()


# ==========================================
# TOKEN VERIFICATION
# ==========================================

def verify_token(
    token: str,
    expected_hash: str,
) -> bool:
    """
    Compare a raw token with its stored digest.

    Invalid input is rejected without exposing
    the supplied token or digest.
    """

    try:

        validated_hash = validate_token_hash(
            expected_hash
        )

        actual_hash = hash_token(token)

    except InvalidTokenError:

        return False

    return hmac.compare_digest(
        actual_hash,
        validated_hash,
    )


# ==========================================
# TOKEN PAIR GENERATION
# ==========================================

def generate_token_pair() -> TokenPair:

    token = generate_token()

    return TokenPair(
        token=token,
        token_hash=hash_token(token),
    )
