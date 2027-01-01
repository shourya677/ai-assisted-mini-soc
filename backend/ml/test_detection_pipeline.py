import pandas as pd
import pytest

from backend.ml.detection_pipeline import run_ml_detection


class FakeDetector:
    """A lightweight detector for testing pipeline integration."""

    feature_columns_ = [
        "total_attempts",
        "failed_attempts",
        "successful_attempts",
        "failure_ratio",
        "unique_destination_users",
        "unique_destination_computers",
        "unique_authentication_types",
        "unique_logon_types",
    ]

    def predict(self, features):
        return pd.DataFrame({
            "prediction": [-1] + [1] * (len(features) - 1),
            "is_anomaly": [True] + [False] * (len(features) - 1),
            "anomaly_score": [0.25] + [0.0] * (len(features) - 1),
        })


@pytest.fixture
def sample_authentication_data():
    return pd.DataFrame([
        {
            "time": "100",
            "source_user": "U1",
            "destination_user": "U2",
            "source_computer": "C1",
            "destination_computer": "C2",
            "authentication_type": "Kerberos",
            "logon_type": "Network",
            "orientation": "LogOn",
            "success": "Failure",
        },
        {
            "time": "120",
            "source_user": "U1",
            "destination_user": "U3",
            "source_computer": "C1",
            "destination_computer": "C3",
            "authentication_type": "Kerberos",
            "logon_type": "Network",
            "orientation": "LogOn",
            "success": "Success",
        },
    ])


def test_detection_pipeline_generates_and_saves_alerts(
    sample_authentication_data, monkeypatch
):
    saved = {}

    def fake_save(alerts, db_path=None):
        saved["alerts"] = alerts
        saved["db_path"] = db_path
        return [101 + index for index in range(len(alerts))]

    monkeypatch.setattr(
        "backend.ml.detection_pipeline.save_ml_alerts",
        fake_save,
    )

    result = run_ml_detection(
        sample_authentication_data,
        FakeDetector(),
        db_path="test_soc.db",
    )

    assert result["total_windows"] == 1
    assert result["anomaly_count"] == 1
    assert len(result["alerts"]) == 1
    assert result["saved_alert_ids"] == [101]
    assert saved["db_path"] == "test_soc.db"
    assert len(saved["alerts"]) == 1


def test_detection_pipeline_returns_expected_keys(
    sample_authentication_data, monkeypatch
):
    monkeypatch.setattr(
        "backend.ml.detection_pipeline.save_ml_alerts",
        lambda alerts, db_path=None: [101] * len(alerts),
    )

    result = run_ml_detection(
        sample_authentication_data,
        FakeDetector(),
    )

    expected_keys = {
        "features",
        "predictions",
        "alerts",
        "saved_alert_ids",
        "total_windows",
        "anomaly_count",
    }

    assert set(result.keys()) == expected_keys


def test_detection_pipeline_rejects_non_dataframe():
    with pytest.raises(TypeError):
        run_ml_detection([], FakeDetector())


def test_detection_pipeline_rejects_empty_dataframe():
    with pytest.raises(ValueError, match="cannot be empty"):
        run_ml_detection(pd.DataFrame(), FakeDetector())


def test_detection_pipeline_rejects_missing_detector(
    sample_authentication_data
):
    with pytest.raises(ValueError, match="required"):
        run_ml_detection(sample_authentication_data, None)


def test_detection_pipeline_rejects_untrained_detector(
    sample_authentication_data
):
    class UntrainedDetector:
        feature_columns_ = None

    with pytest.raises(ValueError, match="Train the model"):
        run_ml_detection(sample_authentication_data, UntrainedDetector())


def test_detection_pipeline_rejects_missing_model_features(
    sample_authentication_data
):
    class IncompatibleDetector:
        feature_columns_ = ["unknown_feature"]

    with pytest.raises(ValueError, match="missing"):
        run_ml_detection(
            sample_authentication_data,
            IncompatibleDetector(),
        )
