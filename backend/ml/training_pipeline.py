import pandas as pd

from backend.ml.preprocessing import preprocess_authentication_data
from backend.ml.feature_engineering import build_authentication_features
from backend.ml.model import AuthenticationAnomalyDetector
from backend.ml.evaluation import evaluate_model


def run_training_pipeline(
    authentication_data: pd.DataFrame,
    contamination: float = 0.05,
    window_seconds: int = 300,
):
    """
    Train and evaluate the authentication anomaly detector.

    Labels are supplied separately for evaluation.
    Isolation Forest is trained without attack labels.
    """

    if not isinstance(authentication_data, pd.DataFrame):
        raise TypeError("Authentication data must be a DataFrame")

    cleaned_data = preprocess_authentication_data(
        authentication_data
    )

    features = build_authentication_features(
        cleaned_data,
        window_seconds=window_seconds,
    )

    if len(features) < 2:
        raise ValueError(
            "At least two feature windows are required for training"
        )

    feature_columns = [
        column
        for column in features.columns
        if column not in ("window_start", "source_user", "source_computer")
    ]

    X = features[feature_columns]

    detector = AuthenticationAnomalyDetector(
        contamination=contamination
    )

    detector.train(X)

    predictions = detector.predict(X)

    # Isolation Forest: 1 = normal, -1 = anomaly.
    # Evaluation: 0 = normal, 1 = anomaly.
    predicted_labels = (
        predictions["prediction"] == -1
    ).astype(int)

    return {
        "detector": detector,
        "features": features,
        "predictions": predictions,
        "predicted_labels": predicted_labels,
        "feature_columns": feature_columns,
    }


def evaluate_training_pipeline(
    pipeline_result,
    ground_truth_labels,
):
    """
    Evaluate predictions against independently supplied labels.
    """

    if "predicted_labels" not in pipeline_result:
        raise ValueError("Invalid training pipeline result")

    return evaluate_model(
        ground_truth_labels,
        pipeline_result["predicted_labels"],
    )
