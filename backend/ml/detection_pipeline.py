
import pandas as pd

from backend.ml.preprocessing import preprocess_authentication_data
from backend.ml.feature_engineering import build_authentication_features
from backend.ml.alert_generator import generate_ml_alerts
from backend.ml.ml_alert_repository import save_ml_alerts


def run_ml_detection(
    authentication_data: pd.DataFrame,
    detector,
    db_path=None,
) -> dict:
    """
    Run ML-based anomaly detection on authentication records.

    The detector must already be trained. Generated anomaly alerts
    are saved to the ML alerts table in SQLite.

    Supports both:
        - feature_columns: project AuthenticationAnomalyDetector
        - feature_columns_: sklearn-style detectors and test fixtures
    """

    # 1. Validate input data.
    if not isinstance(authentication_data, pd.DataFrame):
        raise TypeError(
            "authentication_data must be a pandas DataFrame"
        )

    if authentication_data.empty:
        raise ValueError(
            "Authentication data cannot be empty"
        )

    # 2. Validate the detector.
    if detector is None:
        raise ValueError(
            "A trained anomaly detector is required"
        )

    # 3. Retrieve trained feature columns.
    feature_columns = getattr(
        detector,
        "feature_columns",
        None,
    )

    if not feature_columns:
        feature_columns = getattr(
            detector,
            "feature_columns_",
            None,
        )

    if not feature_columns:
        raise ValueError(
            "The detector does not contain trained feature columns. "
            "Train the model before running detection."
        )

    # 4. Preprocess authentication records.
    cleaned_data = preprocess_authentication_data(
        authentication_data
    )

    if cleaned_data.empty:
        raise ValueError(
            "No valid authentication records after preprocessing"
        )

    # 5. Generate five-minute behavioural features.
    features = build_authentication_features(
        cleaned_data,
        window_seconds=300,
    )

    if features.empty:
        raise ValueError(
            "No features could be generated from the data"
        )

    # 6. Validate required model features.
    missing_columns = [
        column
        for column in feature_columns
        if column not in features.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Required model features are missing: {missing_columns}"
        )

    # 7. Preserve the exact feature order used during training.
    X = features.loc[:, feature_columns]

    # 8. Generate predictions.
    predictions = detector.predict(X)

    # 9. Generate anomaly alerts.
    alerts = generate_ml_alerts(
        features,
        predictions,
    )

    # 10. Save alerts to SQLite.
    if alerts:
        saved_alert_ids = save_ml_alerts(
            alerts,
            db_path=db_path,
        )
    else:
        saved_alert_ids = []

    # 11. Return detection results.
    return {
        "features": features,
        "predictions": predictions,
        "alerts": alerts,
        "saved_alert_ids": saved_alert_ids,
        "total_windows": len(features),
        "anomaly_count": len(alerts),
    }
