import pandas as pd
import pytest

from backend.ml.training_pipeline import (
    run_training_pipeline,
    evaluate_training_pipeline,
)


def create_sample_authentication_data():
    records = []

    # Normal authentication activity
    for i in range(20):
        records.append({
            "time": str(i * 10),
            "source_user": "normal_user",
            "destination_user": "employee",
            "source_computer": "COMP001",
            "destination_computer": "SERVER001",
            "authentication_type": "Kerberos",
            "logon_type": "Network",
            "success": "Success",
            "orientation": "LogOn",
        })

    # Failed authentication activity
    for i in range(20):
        records.append({
            "time": str(1000 + i * 10),
            "source_user": "suspicious_user",
            "destination_user": f"user_{i}",
            "source_computer": "COMP999",
            "destination_computer": f"SERVER{i}",
            "authentication_type": "NTLM",
            "logon_type": "Network",
            "success": "Failure",
            "orientation": "LogOn",
        })

    return pd.DataFrame(records)


def test_training_pipeline_returns_expected_outputs():
    data = create_sample_authentication_data()

    result = run_training_pipeline(data)

    assert "detector" in result
    assert "features" in result
    assert "predictions" in result
    assert "predicted_labels" in result
    assert "feature_columns" in result

    assert len(result["features"]) > 0
    assert len(result["predictions"]) == len(result["features"])


def test_training_pipeline_predictions_are_valid():
    data = create_sample_authentication_data()

    result = run_training_pipeline(data)

    assert set(result["predicted_labels"].unique()).issubset({0, 1})


def test_training_pipeline_evaluation():
    data = create_sample_authentication_data()

    result = run_training_pipeline(data)

    actual_labels = [0] * len(result["predicted_labels"])

    metrics = evaluate_training_pipeline(
        result,
        actual_labels,
    )

    assert "accuracy" in metrics
    assert "precision" in metrics
    assert "recall" in metrics
    assert "f1_score" in metrics
    assert "confusion_matrix" in metrics


def test_training_pipeline_rejects_non_dataframe():
    with pytest.raises(TypeError):
        run_training_pipeline([1, 2, 3])


def test_training_pipeline_rejects_insufficient_features():
    data = create_sample_authentication_data().iloc[:1]

    with pytest.raises(ValueError):
        run_training_pipeline(data)
