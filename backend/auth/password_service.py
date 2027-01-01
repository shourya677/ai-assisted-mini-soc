
"""
Secure Argon2id password hashing service for Mini SOC.

Responsibilities:
- Hash validated passwords.
- Verify supplied passwords.
- Validate encoded Argon2id hashes.
- Restrict verification resource consumption.
- Detect outdated hashing parameters.

This module does not access the database or create sessions.
"""

import base64
import binascii
import re

from argon2 import PasswordHasher, extract_parameters

from argon2.exceptions import (
    HashingError,
    InvalidHashError,
    VerificationError,
    VerifyMismatchError,
)

from argon2.low_level import Type

from backend.auth.password_policy import (
    PasswordPolicyError,
    validate_new_password,
    validate_login_password,
)

from backend.auth.crypto_guard import crypto_operation


# ==========================================
# ARGON2ID CONFIGURATION
# ==========================================

ARGON2_VERSION = 19

ARGON2_MEMORY_COST = 65536
ARGON2_TIME_COST = 3
ARGON2_PARALLELISM = 4

ARGON2_SALT_LENGTH = 16
ARGON2_HASH_LENGTH = 32


# ==========================================
# ACCEPTED VERIFICATION LIMITS
# ==========================================

MIN_MEMORY_COST = 8192
MAX_MEMORY_COST = 65536

MIN_TIME_COST = 1
MAX_TIME_COST = 3

MIN_PARALLELISM = 1
MAX_PARALLELISM = 4

MIN_SALT_LENGTH = 16
MAX_SALT_LENGTH = 32

MIN_HASH_LENGTH = 16
MAX_HASH_LENGTH = 64

MAX_ENCODED_HASH_LENGTH = 512


# ==========================================
# ENCODED HASH FORMAT
# ==========================================

ARGON2_HASH_PATTERN = re.compile(
    r"\$argon2id"
    r"\$v=(?P<version>[0-9]{1,3})"
    r"\$m=(?P<memory>[0-9]{1,9}),"
    r"t=(?P<time>[0-9]{1,9}),"
    r"p=(?P<parallelism>[0-9]{1,9})"
    r"\$(?P<salt>[A-Za-z0-9+/]+)"
    r"\$(?P<digest>[A-Za-z0-9+/]+)",
    re.ASCII,
)


# ==========================================
# SAFE SERVICE EXCEPTIONS
# ==========================================

class PasswordServiceError(RuntimeError):
    """Password service operation failed."""


class InvalidPasswordHashError(ValueError):
    """Stored password hash is invalid or unsupported."""


# ==========================================
# PASSWORD HASHER
# ==========================================

_PASSWORD_HASHER = PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_COST,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LENGTH,
    salt_len=ARGON2_SALT_LENGTH,
    type=Type.ID,
)


# ==========================================
# PUBLIC CONFIGURATION
# ==========================================

def get_hashing_configuration() -> dict:
    """Return non-sensitive hashing configuration."""

    return {
        "algorithm": "argon2id",
        "version": ARGON2_VERSION,
        "memory_cost": ARGON2_MEMORY_COST,
        "time_cost": ARGON2_TIME_COST,
        "parallelism": ARGON2_PARALLELISM,
        "salt_length": ARGON2_SALT_LENGTH,
        "hash_length": ARGON2_HASH_LENGTH,
        "max_encoded_hash_length": (
            MAX_ENCODED_HASH_LENGTH
        ),
    }


# ==========================================
# BASE64 COMPONENT VALIDATION
# ==========================================

def _decode_hash_component(value: str) -> bytes:
    """
    Decode and validate canonical unpadded Base64.

    Argon2 encoded hashes use unpadded Base64.
    """

    padding = "=" * (-len(value) % 4)

    try:
        decoded = base64.b64decode(
            value + padding,
            validate=True,
        )

    except (ValueError, binascii.Error):
        raise InvalidPasswordHashError(
            "Invalid password hash encoding."
        ) from None

    canonical = (
        base64.b64encode(decoded)
        .decode("ascii")
        .rstrip("=")
    )

    if canonical != value:
        raise InvalidPasswordHashError(
            "Invalid password hash encoding."
        )

    return decoded


# ==========================================
# ENCODED HASH VALIDATION
# ==========================================

def validate_encoded_hash(encoded_hash: str) -> str:
    """
    Validate an encoded Argon2id password hash.

    Validation is performed before any expensive
    cryptographic verification operation.
    """

    if not isinstance(encoded_hash, str):
        raise InvalidPasswordHashError(
            "Invalid password hash type."
        )

    if not encoded_hash:
        raise InvalidPasswordHashError(
            "Invalid password hash."
        )

    if len(encoded_hash) > MAX_ENCODED_HASH_LENGTH:
        raise InvalidPasswordHashError(
            "Password hash exceeds permitted size."
        )

    match = ARGON2_HASH_PATTERN.fullmatch(
        encoded_hash
    )

    if match is None:
        raise InvalidPasswordHashError(
            "Unsupported password hash format."
        )

    version = int(match.group("version"))
    memory_cost = int(match.group("memory"))
    time_cost = int(match.group("time"))
    parallelism = int(
        match.group("parallelism")
    )

    # Reject noncanonical numeric representations.

    for name in (
        "version",
        "memory",
        "time",
        "parallelism",
    ):
        value = match.group(name)

        if str(int(value)) != value:
            raise InvalidPasswordHashError(
                "Invalid password hash parameters."
            )

    if version != ARGON2_VERSION:
        raise InvalidPasswordHashError(
            "Unsupported password hash version."
        )

    if not (
        MIN_MEMORY_COST
        <= memory_cost
        <= MAX_MEMORY_COST
    ):
        raise InvalidPasswordHashError(
            "Password hash memory cost is unsupported."
        )

    if not (
        MIN_TIME_COST
        <= time_cost
        <= MAX_TIME_COST
    ):
        raise InvalidPasswordHashError(
            "Password hash time cost is unsupported."
        )

    if not (
        MIN_PARALLELISM
        <= parallelism
        <= MAX_PARALLELISM
    ):
        raise InvalidPasswordHashError(
            "Password hash parallelism is unsupported."
        )

    if memory_cost < 8 * parallelism:
        raise InvalidPasswordHashError(
            "Invalid password hash memory configuration."
        )

    salt = _decode_hash_component(
        match.group("salt")
    )

    digest = _decode_hash_component(
        match.group("digest")
    )

    if not (
        MIN_SALT_LENGTH
        <= len(salt)
        <= MAX_SALT_LENGTH
    ):
        raise InvalidPasswordHashError(
            "Unsupported password hash salt length."
        )

    if not (
        MIN_HASH_LENGTH
        <= len(digest)
        <= MAX_HASH_LENGTH
    ):
        raise InvalidPasswordHashError(
            "Unsupported password hash digest length."
        )

    try:
        parameters = extract_parameters(
            encoded_hash
        )

    except (InvalidHashError, ValueError):
        raise InvalidPasswordHashError(
            "Invalid encoded password hash."
        ) from None

    if (
        parameters.type != Type.ID
        or parameters.version != version
        or parameters.memory_cost != memory_cost
        or parameters.time_cost != time_cost
        or parameters.parallelism != parallelism
        or parameters.salt_len != len(salt)
        or parameters.hash_len != len(digest)
    ):
        raise InvalidPasswordHashError(
            "Inconsistent password hash parameters."
        )

    return encoded_hash


# ==========================================
# PASSWORD HASH GENERATION
# ==========================================

def hash_password(password: str) -> str:
    """
    Validate and securely hash a new password.

    A new random salt is generated automatically
    for every hashing operation.
    """

    validated_password = validate_new_password(
        password
    )

    try:
        with crypto_operation():
            encoded_hash = _PASSWORD_HASHER.hash(
                validated_password
            )

    except HashingError:
        raise PasswordServiceError(
            "Password hashing failed."
        ) from None

    try:
        return validate_encoded_hash(
            encoded_hash
        )

    except InvalidPasswordHashError:
        raise PasswordServiceError(
            "Generated password hash is invalid."
        ) from None


# ==========================================
# PASSWORD VERIFICATION
# ==========================================

def verify_password(
    password: str,
    encoded_hash: str,
) -> bool:
    """
    Verify a supplied password against a stored hash.

    Invalid input, invalid hashes and mismatched
    passwords return False.

    Operational cryptographic failures raise a safe
    PasswordServiceError.
    """

    try:
        validated_password = (
            validate_login_password(password)
        )

        validated_hash = validate_encoded_hash(
            encoded_hash
        )

    except (
        PasswordPolicyError,
        InvalidPasswordHashError,
    ):
        return False

    try:
        with crypto_operation():
            return bool(
                _PASSWORD_HASHER.verify(
                    validated_hash,
                    validated_password,
                )
            )

    except VerifyMismatchError:
        return False

    except InvalidHashError:
        return False

    except VerificationError:
        raise PasswordServiceError(
            "Password verification failed."
        ) from None


# ==========================================
# PASSWORD REHASH DETECTION
# ==========================================

def needs_rehash(encoded_hash: str) -> bool:
    """
    Determine whether a valid stored password hash
    differs from the current hashing configuration.

    Invalid hashes are rejected.
    """

    validated_hash = validate_encoded_hash(
        encoded_hash
    )

    try:
        return _PASSWORD_HASHER.check_needs_rehash(
            validated_hash
        )

    except (InvalidHashError, ValueError):
        raise InvalidPasswordHashError(
            "Invalid password hash."
        ) from None
