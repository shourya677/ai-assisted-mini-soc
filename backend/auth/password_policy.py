
"""
Centralized password validation policy for Mini SOC.

This module validates password inputs without hashing,
storing, logging, or modifying password contents.
"""

from dataclasses import dataclass


# ==========================================
# PASSWORD POLICY CONFIGURATION
# ==========================================

MIN_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 128
MAX_PASSWORD_BYTES = 512


# ==========================================
# VALIDATION ERROR CODES
# ==========================================

class PasswordPolicyError(ValueError):
    """Safe password validation exception."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


# ==========================================
# PUBLIC PASSWORD POLICY
# ==========================================

@dataclass(frozen=True, slots=True)
class PasswordPolicy:
    min_length: int = MIN_PASSWORD_LENGTH
    max_length: int = MAX_PASSWORD_LENGTH
    max_bytes: int = MAX_PASSWORD_BYTES
    unicode_allowed: bool = True
    spaces_allowed: bool = True


PASSWORD_POLICY = PasswordPolicy()


def get_password_policy() -> dict:
    """Return public password policy information."""

    return {
        "min_length": PASSWORD_POLICY.min_length,
        "max_length": PASSWORD_POLICY.max_length,
        "max_bytes": PASSWORD_POLICY.max_bytes,
        "unicode_allowed": PASSWORD_POLICY.unicode_allowed,
        "spaces_allowed": PASSWORD_POLICY.spaces_allowed,
    }


# ==========================================
# COMMON PASSWORD INPUT VALIDATION
# ==========================================

def _validate_password_input(
    password: str,
    *,
    minimum_length: int,
) -> str:
    """
    Validate password type, length and encoding.

    The original password is returned unchanged.
    Password contents must never appear in errors.
    """

    if not isinstance(password, str):
        raise PasswordPolicyError(
            "INVALID_TYPE",
            "Password must be a string.",
        )

    length = len(password)

    if length < minimum_length:
        raise PasswordPolicyError(
            "PASSWORD_TOO_SHORT",
            (
                "Password must contain at least "
                f"{minimum_length} characters."
            ),
        )

    if length > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            "PASSWORD_TOO_LONG",
            (
                "Password must not exceed "
                f"{MAX_PASSWORD_LENGTH} characters."
            ),
        )

    if "\x00" in password:
        raise PasswordPolicyError(
            "INVALID_CHARACTER",
            "Password contains an unsupported character.",
        )

    try:
        encoded = password.encode(
            "utf-8",
            errors="strict",
        )

    except UnicodeEncodeError:
        raise PasswordPolicyError(
            "INVALID_ENCODING",
            "Password contains invalid Unicode characters.",
        ) from None

    if len(encoded) > MAX_PASSWORD_BYTES:
        raise PasswordPolicyError(
            "PASSWORD_TOO_LARGE",
            "Password exceeds the permitted encoded size.",
        )

    return password


# ==========================================
# NEW PASSWORD VALIDATION
# ==========================================

def validate_new_password(password: str) -> str:
    """
    Validate a newly created or changed password.

    Enforces the complete password creation policy.
    """

    validated = _validate_password_input(
        password,
        minimum_length=MIN_PASSWORD_LENGTH,
    )

    if not validated.strip():
        raise PasswordPolicyError(
            "PASSWORD_ONLY_WHITESPACE",
            "Password cannot consist only of whitespace.",
        )

    return validated


# ==========================================
# LOGIN PASSWORD VALIDATION
# ==========================================

def validate_login_password(password: str) -> str:
    """
    Validate password input before authentication.

    Does not enforce the current creation minimum.
    Existing credentials must remain verifiable after
    future password policy changes.
    """

    return _validate_password_input(
        password,
        minimum_length=1,
    )
