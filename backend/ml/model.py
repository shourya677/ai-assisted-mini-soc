from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import IsolationForest


class AuthenticationAnomalyDetector:
    """
    Isolation Forest-based anomaly detector for
    authentication behavioural features.
    """

    def __init__(
        self,
        contamination: float = 0.05,
        n_estimators: int = 100,
        random_state: int = 42,
    ):
        if not 0 < contamination <= 0.5:
            raise ValueError(
                "contamination must be greater than 0 and at most 0.5"
            )

        if n_estimators <= 0:
            raise ValueError("n_estimators must be greater than zero")

        self.contamination = contamination
        self.n_estimators = n_estimators
        self.random_state = random_state

        self.model = IsolationForest(
            contamination=contamination,
            n_estimators=n_estimators,
            random_state=random_state,
        )

        self.feature_columns = None
        self.is_trained = False

    def train(self, features: pd.DataFrame):
        """
        Train the model using numerical behavioural features.

        Identifier columns such as source_user and
        source_computer must not be included.
        """

        if not isinstance(features, pd.DataFrame):
            raise TypeError("Features must be a pandas DataFrame")

        if features.empty:
            raise ValueError("Training data cannot be empty")

        if features.select_dtypes(
            include=["object", "string", "category"]
        ).shape[1] > 0:
            raise ValueError(
                "Training data must contain numerical features only"
            )

        if not all(
            pd.api.types.is_numeric_dtype(dtype)
            for dtype in features.dtypes
        ):
            raise ValueError(
                "All feature columns must be numerical"
            )

        if features.isna().any().any():
            raise ValueError(
                "Training data contains missing values"
            )

        if not features.columns.is_unique:
            raise ValueError(
                "Feature column names must be unique"
            )

        self.feature_columns = list(features.columns)

        self.model.fit(features)

        self.is_trained = True

        return self

    def predict(self, features: pd.DataFrame) -> pd.DataFrame:
        """
        Predict normal or anomalous authentication behaviour.

        Prediction:
            1  = Normal
           -1  = Anomaly

        Anomaly score:
            Higher values indicate more anomalous behaviour.
        """

        if not self.is_trained:
            raise RuntimeError(
                "Model must be trained before prediction"
            )

        self._validate_prediction_features(features)

        predictions = self.model.predict(features)

        # Isolation Forest decision_function:
        # Lower values indicate more anomalous observations.
        decision_scores = self.model.decision_function(features)

        result = pd.DataFrame(index=features.index)

        result["prediction"] = predictions

        result["is_anomaly"] = predictions == -1

        # Convert the decision score into an anomaly-oriented score.
        result["anomaly_score"] = -decision_scores

        return result

    def _validate_prediction_features(
        self,
        features: pd.DataFrame,
    ):
        if not isinstance(features, pd.DataFrame):
            raise TypeError("Features must be a pandas DataFrame")

        if features.empty:
            raise ValueError("Prediction data cannot be empty")

        if list(features.columns) != self.feature_columns:
            raise ValueError(
                "Prediction feature columns must match training columns"
            )

        if not all(
            pd.api.types.is_numeric_dtype(dtype)
            for dtype in features.dtypes
        ):
            raise ValueError(
                "Prediction features must be numerical"
            )

        if features.isna().any().any():
            raise ValueError(
                "Prediction data contains missing values"
            )

    def save(self, file_path: str):
        """Save the trained model to disk."""

        if not self.is_trained:
            raise RuntimeError(
                "Cannot save an untrained model"
            )

        path = Path(file_path)

        path.parent.mkdir(
            parents=True,
            exist_ok=True,
        )

        joblib.dump(self, path)

    @staticmethod
    def load(file_path: str):
        """Load a previously trained model."""

        path = Path(file_path)

        if not path.exists():
            raise FileNotFoundError(
                f"Model file not found: {path}"
            )

        detector = joblib.load(path)

        if not isinstance(
            detector,
            AuthenticationAnomalyDetector,
        ):
            raise TypeError(
                "File does not contain a valid authentication detector"
            )

        return detector


if __name__ == "__main__":
    print("Isolation Forest model module is ready.")
