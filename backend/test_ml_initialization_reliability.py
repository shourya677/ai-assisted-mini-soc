import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from fastapi import HTTPException

import backend.api as api


@pytest.fixture(autouse=True)
def reset_detector(monkeypatch):
    monkeypatch.setattr(api, "_ml_detector", None)


def valid_detector():
    return SimpleNamespace(
        is_trained=True,
        feature_columns=list(api.EXPECTED_ML_FEATURES),
    )


def test_concurrent_initialization_loads_once(monkeypatch):
    detector = valid_detector()
    barrier = threading.Barrier(12)

    def load(*args, **kwargs):
        time.sleep(0.05)
        return detector

    loader = Mock(side_effect=load)

    monkeypatch.setattr(
        api.AuthenticationAnomalyDetector,
        "load",
        loader,
    )

    def worker(_):
        barrier.wait(timeout=10)
        return api.get_ml_detector()

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(worker, range(12)))

    assert all(result is detector for result in results)
    loader.assert_called_once()


def test_cached_model_is_reused(monkeypatch):
    detector = valid_detector()
    loader = Mock(return_value=detector)

    monkeypatch.setattr(
        api.AuthenticationAnomalyDetector,
        "load",
        loader,
    )

    for _ in range(100):
        assert api.get_ml_detector() is detector

    loader.assert_called_once()


def test_failed_initialization_can_retry(monkeypatch):
    detector = valid_detector()

    loader = Mock(
        side_effect=[
            FileNotFoundError("synthetic"),
            detector,
        ]
    )

    monkeypatch.setattr(
        api.AuthenticationAnomalyDetector,
        "load",
        loader,
    )

    with pytest.raises(HTTPException) as error:
        api.get_ml_detector()

    assert error.value.status_code == 503
    assert api._ml_detector is None
    assert api.get_ml_detector() is detector
    assert loader.call_count == 2


def test_untrained_model_is_not_cached(monkeypatch):
    detector = valid_detector()
    detector.is_trained = False

    monkeypatch.setattr(
        api.AuthenticationAnomalyDetector,
        "load",
        Mock(return_value=detector),
    )

    with pytest.raises(HTTPException) as error:
        api.get_ml_detector()

    assert error.value.status_code == 503
    assert api._ml_detector is None


def test_invalid_feature_model_is_not_cached(monkeypatch):
    detector = valid_detector()
    detector.feature_columns = ["invalid_feature"]

    monkeypatch.setattr(
        api.AuthenticationAnomalyDetector,
        "load",
        Mock(return_value=detector),
    )

    with pytest.raises(HTTPException) as error:
        api.get_ml_detector()

    assert error.value.status_code == 503
    assert api._ml_detector is None
