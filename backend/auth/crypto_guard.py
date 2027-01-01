
"""
Bounded concurrency protection for expensive
cryptographic operations.

The default guard limits concurrent Argon2id
operations within a single Python process.
"""

import math
import threading

from contextlib import contextmanager
from typing import Iterator


# ==========================================
# CONFIGURATION
# ==========================================

MAX_CONCURRENT_CRYPTO_OPERATIONS = 2

CRYPTO_ACQUIRE_TIMEOUT_SECONDS = 1.0

MAX_SUPPORTED_CONCURRENCY = 64

MAX_SUPPORTED_TIMEOUT_SECONDS = 60.0


# ==========================================
# EXCEPTIONS
# ==========================================

class CryptoCapacityError(RuntimeError):
    """
    Cryptographic processing capacity is unavailable.
    """


# ==========================================
# CONCURRENCY GUARD
# ==========================================

class CryptoConcurrencyGuard:
    """
    Thread-safe bounded concurrency guard.

    Capacity is released even when the protected
    operation raises an exception.
    """

    def __init__(
        self,
        *,
        max_concurrent: int = MAX_CONCURRENT_CRYPTO_OPERATIONS,
        acquire_timeout: float = CRYPTO_ACQUIRE_TIMEOUT_SECONDS,
    ):

        if (
            type(max_concurrent) is not int
            or not 1 <= max_concurrent <= MAX_SUPPORTED_CONCURRENCY
        ):

            raise ValueError(
                "Invalid cryptographic concurrency limit."
            )

        if type(acquire_timeout) not in (int, float):

            raise ValueError(
                "Invalid cryptographic acquisition timeout."
            )

        if not (
            0 <= acquire_timeout
            <= MAX_SUPPORTED_TIMEOUT_SECONDS
        ):

            raise ValueError(
                "Invalid cryptographic acquisition timeout."
            )

        if not math.isfinite(acquire_timeout):

            raise ValueError(
                "Invalid cryptographic acquisition timeout."
            )

        self._max_concurrent = max_concurrent

        self._acquire_timeout = float(acquire_timeout)

        self._semaphore = threading.BoundedSemaphore(
            value=max_concurrent
        )

    @property
    def max_concurrent(self) -> int:

        return self._max_concurrent

    @property
    def acquire_timeout(self) -> float:

        return self._acquire_timeout

    @contextmanager
    def acquire(self) -> Iterator[None]:
        """
        Acquire one cryptographic processing slot.

        Raises CryptoCapacityError when no slot
        becomes available within the configured wait.
        """

        acquired = self._semaphore.acquire(
            timeout=self._acquire_timeout
        )

        if not acquired:

            raise CryptoCapacityError(
                "Authentication processing is temporarily busy."
            )

        try:

            yield

        finally:

            self._semaphore.release()


# ==========================================
# PROCESS-WIDE DEFAULT GUARD
# ==========================================

_DEFAULT_CRYPTO_GUARD = CryptoConcurrencyGuard()


def get_crypto_configuration() -> dict:
    """
    Return non-sensitive concurrency configuration.
    """

    return {
        "max_concurrent_operations":
            _DEFAULT_CRYPTO_GUARD.max_concurrent,

        "acquire_timeout_seconds":
            _DEFAULT_CRYPTO_GUARD.acquire_timeout,

        "scope": "process",
    }


@contextmanager
def crypto_operation() -> Iterator[None]:
    """
    Protect an expensive cryptographic operation
    using the shared process-wide guard.
    """

    with _DEFAULT_CRYPTO_GUARD.acquire():

        yield
