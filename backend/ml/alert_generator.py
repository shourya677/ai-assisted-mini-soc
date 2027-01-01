from dataclasses import dataclass
import pandas as pd


@dataclass
class MLAnomalyAlert:
    source_user: str
    source_computer: str
    window_start: int
    anomaly_score: float
    severity: str
    message: str


def generate_ml_alerts(
    features: pd.DataFrame,
    predictions: pd.DataFrame,
):
    """
    Convert Isolation Forest predictions into ML anomaly alerts.

    Only anomalous records generate alerts.
    """

    if not isinstance(features, pd.DataFrame):
        raise TypeError("Features must be a DataFrame")

    if not isinstance(predictions, pd.DataFrame):
        raise TypeError("Predictions must be a DataFrame")

    if len(features) != len(predictions):
        raise ValueError(
            "Features and predictions must have equal lengths"
        )

    required_feature_columns = {
        "window_start",
        "source_user",
        "source_computer",
    }

    required_prediction_columns = {
        "prediction",
        "is_anomaly",
        "anomaly_score",
    }

    missing_features = required_feature_columns - set(features.columns)
    missing_predictions = (
        required_prediction_columns - set(predictions.columns)
    )

    if missing_features:
        raise ValueError(
            f"Missing feature columns: {sorted(missing_features)}"
        )

    if missing_predictions:
        raise ValueError(
            f"Missing prediction columns: {sorted(missing_predictions)}"
        )

    if features.isnull().any().any():
        raise ValueError("Features cannot contain missing values")

    if predictions.isnull().any().any():
        raise ValueError("Predictions cannot contain missing values")

    if not predictions["prediction"].isin([1, -1]).all():
        raise ValueError("Predictions must contain only 1 or -1")

    if not predictions["is_anomaly"].isin([True, False]).all():
        raise ValueError("is_anomaly must contain boolean values")

    if not (
        predictions["is_anomaly"]
        == (predictions["prediction"] == -1)
    ).all():
        raise ValueError(
            "Prediction and is_anomaly values are inconsistent"
        )

    if not pd.to_numeric(
        predictions["anomaly_score"], errors="coerce"
    ).notna().all():
        raise ValueError("Anomaly scores must be numeric")

    alerts = []

    for position in range(len(features)):
        feature_row = features.iloc[position]
        prediction_row = predictions.iloc[position]

        if not prediction_row["is_anomaly"]:
            continue

        source_user = str(feature_row["source_user"])
        source_computer = str(feature_row["source_computer"])
        window_start = int(feature_row["window_start"])
        anomaly_score = float(prediction_row["anomaly_score"])

        alerts.append(
            MLAnomalyAlert(
                source_user=source_user,
                source_computer=source_computer,
                window_start=window_start,
                anomaly_score=anomaly_score,
                severity="UNASSESSED",
                message=(
                    "Unusual authentication behaviour detected "
                    f"for user {source_user} on computer "
                    f"{source_computer}. "
                    f"Anomaly score: {anomaly_score:.4f}"
                ),
            )
        )

    return alerts
