import pandas as pd
import pytest

from backend.ml.alert_generator import (
    MLAnomalyAlert,
    generate_ml_alerts,
)


def create_sample_features():
    return pd.DataFrame([
        {
            "window_start": 0,
            "source_user": "normal_user",
            "source_computer": "COMP001",
            "total_attempts": 10,
        },
        {
            "window_start": 300,
            "source_user": "suspicious_user",
            "source_computer": "COMP999",
            "total_attempts": 30,
        },
    ])


def create_sample_predictions():
    return pd.DataFrame([
        {
            "prediction": 1,
            "is_anomaly": False,
            "anomaly_score": -0.10,
        },
        {
            "prediction": -1,
            "is_anomaly": True,
            "anomaly_score": 0.25,
        },
    ])


def test_only_anomalies_generate_alerts():
    alerts = generate_ml_alerts(
        create_sample_features(),
        create_sample_predictions(),
    )

    assert len(alerts) == 1
    assert isinstance(alerts[0], MLAnomalyAlert)


def test_alert_contains_correct_information():
    alerts = generate_ml_alerts(
        create_sample_features(),
        create_sample_predictions(),
    )

    alert = alerts[0]

    assert alert.source_user == "suspicious_user"
    assert alert.source_computer == "COMP999"
    assert alert.window_start == 300
    assert alert.anomaly_score == pytest.approx(0.25)
    assert alert.severity == "UNASSESSED"
    assert "Unusual authentication behaviour" in alert.message


def test_no_anomalies_generate_no_alerts():
    predictions = create_sample_predictions()
    predictions["prediction"] = 1
    predictions["is_anomaly"] = False

    alerts = generate_ml_alerts(
        create_sample_features(),
        predictions,
    )

    assert alerts == []


def test_empty_inputs():
    features = create_sample_features().iloc[0:0]
    predictions = create_sample_predictions().iloc[0:0]

    alerts = generate_ml_alerts(features, predictions)

    assert alerts == []


def test_mismatched_lengths():
    features = create_sample_features()

    predictions = create_sample_predictions().iloc[:1]

    with pytest.raises(ValueError):
        generate_ml_alerts(features, predictions)


def test_missing_feature_columns():
    features = pd.DataFrame({
        "source_user": ["user1"],
    })

    predictions = pd.DataFrame({
        "prediction": [-1],
        "is_anomaly": [True],
        "anomaly_score": [0.2],
    })

    with pytest.raises(ValueError):
        generate_ml_alerts(features, predictions)


def test_invalid_prediction_values():
    predictions = create_sample_predictions()
    predictions.loc[1, "prediction"] = 0

    with pytest.raises(ValueError):
        generate_ml_alerts(
            create_sample_features(),
            predictions,
        )


def test_inconsistent_prediction_and_anomaly_flag():
    predictions = create_sample_predictions()
    predictions.loc[1, "is_anomaly"] = False

    with pytest.raises(ValueError):
        generate_ml_alerts(
            create_sample_features(),
            predictions,
        )


def test_missing_values_are_rejected():
    features = create_sample_features()
    features.loc[1, "source_user"] = None

    with pytest.raises(ValueError):
        generate_ml_alerts(
            features,
            create_sample_predictions(),
        )


def test_non_dataframe_features_are_rejected():
    with pytest.raises(TypeError):
        generate_ml_alerts(
            [],
            create_sample_predictions(),
        )
