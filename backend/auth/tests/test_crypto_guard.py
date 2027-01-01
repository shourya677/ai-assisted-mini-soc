
"""
Cryptographic concurrency guard tests.

Tests use synthetic operations and do not access
the live authentication database.
"""

import threading

from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.auth import crypto_guard

from backend.auth.crypto_guard import (
    CryptoCapacityError,
    CryptoConcurrencyGuard,
    crypto_operation,
    get_crypto_configuration,
)


# ==========================================
# DEFAULT CONFIGURATION
# ==========================================

def test_default_configuration():

    assert get_crypto_configuration() == {
        "max_concurrent_operations": 2,
        "acquire_timeout_seconds": 1.0,
        "scope": "process",
    }


def test_default_guard_configuration():

    guard = CryptoConcurrencyGuard()

    assert guard.max_concurrent == 2

    assert guard.acquire_timeout == 1.0


def test_custom_configuration():

    guard = CryptoConcurrencyGuard(
        max_concurrent=3,
        acquire_timeout=0.25,
    )

    assert guard.max_concurrent == 3

    assert guard.acquire_timeout == 0.25


# ==========================================
# CONFIGURATION VALIDATION
# ==========================================

@pytest.mark.parametrize(
    "invalid",
    [
        None,
        True,
        False,
        0,
        -1,
        65,
        1.5,
        "2",
        [],
        {},
    ],
)
def test_invalid_concurrency_limit(invalid):

    with pytest.raises(ValueError):

        CryptoConcurrencyGuard(
            max_concurrent=invalid
        )


@pytest.mark.parametrize(
    "invalid",
    [
        None,
        True,
        False,
        -1,
        61,
        float("inf"),
        float("-inf"),
        float("nan"),
        "1",
        [],
        {},
        10 ** 1000,
    ],
)
def test_invalid_acquisition_timeout(invalid):

    with pytest.raises(ValueError):

        CryptoConcurrencyGuard(
            acquire_timeout=invalid
        )


@pytest.mark.parametrize(
    "valid",
    [1, 2, 64],
)
def test_valid_concurrency_limit(valid):

    guard = CryptoConcurrencyGuard(
        max_concurrent=valid
    )

    assert guard.max_concurrent == valid


@pytest.mark.parametrize(
    "valid",
    [0, 0.01, 1, 60],
)
def test_valid_acquisition_timeout(valid):

    guard = CryptoConcurrencyGuard(
        acquire_timeout=valid
    )

    assert guard.acquire_timeout == float(valid)


# ==========================================
# ACQUISITION AND RELEASE
# ==========================================

def test_single_operation():

    guard = CryptoConcurrencyGuard()

    with guard.acquire():

        assert True


def test_two_operations_allowed():

    guard = CryptoConcurrencyGuard(
        max_concurrent=2,
        acquire_timeout=0,
    )

    with guard.acquire():

        with guard.acquire():

            assert True


def test_third_operation_rejected():

    guard = CryptoConcurrencyGuard(
        max_concurrent=2,
        acquire_timeout=0,
    )

    with guard.acquire():

        with guard.acquire():

            with pytest.raises(CryptoCapacityError):

                with guard.acquire():

                    pytest.fail(
                        "Unexpected capacity acquisition."
                    )


def test_capacity_reusable_after_release():

    guard = CryptoConcurrencyGuard(
        max_concurrent=1,
        acquire_timeout=0,
    )

    for _ in range(100):

        with guard.acquire():

            assert True


def test_failed_acquisition_does_not_release_slot():

    guard = CryptoConcurrencyGuard(
        max_concurrent=1,
        acquire_timeout=0,
    )

    with guard.acquire():

        for _ in range(5):

            with pytest.raises(CryptoCapacityError):

                with guard.acquire():

                    pytest.fail(
                        "Capacity limit exceeded."
                    )

    with guard.acquire():

        assert True


# ==========================================
# EXCEPTION SAFETY
# ==========================================

def test_runtime_exception_releases_capacity():

    guard = CryptoConcurrencyGuard(
        max_concurrent=1,
        acquire_timeout=0,
    )

    with pytest.raises(RuntimeError):

        with guard.acquire():

            raise RuntimeError(
                "Synthetic operation failure."
            )

    with guard.acquire():

        assert True


def test_value_error_releases_capacity():

    guard = CryptoConcurrencyGuard(
        max_concurrent=1,
        acquire_timeout=0,
    )

    with pytest.raises(ValueError):

        with guard.acquire():

            raise ValueError(
                "Synthetic validation failure."
            )

    with guard.acquire():

        assert True


def test_base_exception_releases_capacity():

    class SyntheticInterrupt(BaseException):
        pass

    guard = CryptoConcurrencyGuard(
        max_concurrent=1,
        acquire_timeout=0,
    )

    with pytest.raises(SyntheticInterrupt):

        with guard.acquire():

            raise SyntheticInterrupt()

    with guard.acquire():

        assert True


# ==========================================
# MULTITHREADED CAPACITY
# ==========================================

def test_concurrent_operations_never_exceed_limit():

    guard = CryptoConcurrencyGuard(
        max_concurrent=2,
        acquire_timeout=5,
    )

    lock = threading.Lock()

    release = threading.Event()

    two_active = threading.Event()

    state = {
        "active": 0,
        "peak": 0,
        "completed": 0,
    }

    def worker():

        with guard.acquire():

            with lock:

                state["active"] += 1

                state["peak"] = max(
                    state["peak"],
                    state["active"],
                )

                if state["active"] == 2:

                    two_active.set()

            try:

                assert release.wait(timeout=5)

            finally:

                with lock:

                    state["active"] -= 1

                    state["completed"] += 1

    with ThreadPoolExecutor(max_workers=8) as executor:

        futures = [
            executor.submit(worker)
            for _ in range(8)
        ]

        try:

            assert two_active.wait(timeout=3)

            with lock:

                assert state["active"] == 2

                assert state["peak"] == 2

        finally:

            release.set()

        for future in futures:

            future.result(timeout=6)

    assert state["peak"] == 2

    assert state["active"] == 0

    assert state["completed"] == 8


def test_waiting_operation_acquires_released_slot():

    guard = CryptoConcurrencyGuard(
        max_concurrent=1,
        acquire_timeout=5,
    )

    started = threading.Event()

    acquired = threading.Event()

    def worker():

        started.set()

        with guard.acquire():

            acquired.set()

    with ThreadPoolExecutor(max_workers=1) as executor:

        with guard.acquire():

            future = executor.submit(worker)

            assert started.wait(timeout=3)

            assert not acquired.is_set()

        future.result(timeout=6)

    assert acquired.is_set()


def test_waiting_operation_rejected_at_capacity():

    guard = CryptoConcurrencyGuard(
        max_concurrent=1,
        acquire_timeout=0.05,
    )

    def worker():

        with guard.acquire():

            return True

    with ThreadPoolExecutor(max_workers=1) as executor:

        with guard.acquire():

            future = executor.submit(worker)

            with pytest.raises(CryptoCapacityError):

                future.result(timeout=3)

    with guard.acquire():

        assert True


def test_concurrent_failure_does_not_leak_capacity():

    guard = CryptoConcurrencyGuard(
        max_concurrent=2,
        acquire_timeout=5,
    )

    def worker(index):

        with guard.acquire():

            if index % 2 == 0:

                raise RuntimeError(
                    "Synthetic cryptographic failure."
                )

            return index

    with ThreadPoolExecutor(max_workers=8) as executor:

        futures = [
            executor.submit(worker, index)
            for index in range(20)
        ]

        failures = 0

        successes = 0

        for future in futures:

            try:

                future.result(timeout=6)

                successes += 1

            except RuntimeError as error:

                assert str(error) == (
                    "Synthetic cryptographic failure."
                )

                failures += 1

    assert successes == 10

    assert failures == 10

    with guard.acquire():

        with guard.acquire():

            assert True


# ==========================================
# PROCESS-WIDE GUARD
# ==========================================

def test_shared_crypto_operation(monkeypatch):

    guard = CryptoConcurrencyGuard(
        max_concurrent=1,
        acquire_timeout=0,
    )

    monkeypatch.setattr(
        crypto_guard,
        "_DEFAULT_CRYPTO_GUARD",
        guard,
    )

    with crypto_operation():

        with pytest.raises(CryptoCapacityError):

            with crypto_operation():

                pytest.fail(
                    "Shared guard was bypassed."
                )

    with crypto_operation():

        assert True


def test_shared_guard_recovers_after_failure():

    with pytest.raises(RuntimeError):

        with crypto_operation():

            raise RuntimeError(
                "Synthetic failure."
            )

    with crypto_operation():

        with crypto_operation():

            assert True


def test_capacity_error_has_safe_message():

    guard = CryptoConcurrencyGuard(
        max_concurrent=1,
        acquire_timeout=0,
    )

    with guard.acquire():

        with pytest.raises(CryptoCapacityError) as error:

            with guard.acquire():

                pytest.fail(
                    "Unexpected acquisition."
                )

    assert str(error.value) == (
        "Authentication processing is temporarily busy."
    )


def test_guard_does_not_print(capsys):

    guard = CryptoConcurrencyGuard()

    with guard.acquire():

        pass

    captured = capsys.readouterr()

    assert captured.out == ""

    assert captured.err == ""
