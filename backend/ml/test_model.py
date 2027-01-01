import tempfile
import unittest
from pathlib import Path

import numpy as np
import pandas as pd

from backend.ml.model import AuthenticationAnomalyDetector


class TestAuthenticationAnomalyDetector(unittest.TestCase):

    def setUp(self):
        self.features = pd.DataFrame({
            "total_attempts": [10, 12, 11, 9, 10, 100],
            "failed_attempts": [1, 2, 1, 0, 1, 90],
            "successful_attempts": [9, 10, 10, 9, 9, 10],
            "failure_ratio": [0.1, 0.16, 0.09, 0.0, 0.1, 0.9],
            "unique_destination_users": [2, 3, 2, 1, 2, 30],
            "unique_destination_computers": [2, 2, 3, 1, 2, 25],
            "unique_authentication_types": [1, 1, 2, 1, 1, 5],
            "unique_logon_types": [1, 2, 1, 1, 1, 6],
        })

        self.detector = AuthenticationAnomalyDetector(
            contamination=0.1,
            n_estimators=100,
        )

    def test_model_initialization(self):
        self.assertFalse(self.detector.is_trained)

    def test_model_training(self):
        self.detector.train(self.features)

        self.assertTrue(self.detector.is_trained)

    def test_prediction_after_training(self):
        self.detector.train(self.features)

        results = self.detector.predict(self.features)

        self.assertEqual(len(results), len(self.features))

    def test_prediction_columns(self):
        self.detector.train(self.features)

        results = self.detector.predict(self.features)

        expected_columns = [
            "prediction",
            "is_anomaly",
            "anomaly_score",
        ]

        self.assertEqual(
            list(results.columns),
            expected_columns,
        )

    def test_prediction_values(self):
        self.detector.train(self.features)

        results = self.detector.predict(self.features)

        self.assertTrue(
            set(results["prediction"]).issubset({1, -1})
        )

    def test_anomaly_score_is_numeric(self):
        self.detector.train(self.features)

        results = self.detector.predict(self.features)

        self.assertTrue(
            np.isfinite(results["anomaly_score"]).all()
        )

    def test_prediction_before_training(self):
        with self.assertRaises(RuntimeError):
            self.detector.predict(self.features)

    def test_empty_training_data(self):
        with self.assertRaises(ValueError):
            self.detector.train(pd.DataFrame())

    def test_non_numeric_training_data(self):
        invalid_data = self.features.copy()
        invalid_data["username"] = "user1"

        with self.assertRaises(ValueError):
            self.detector.train(invalid_data)

    def test_missing_training_values(self):
        invalid_data = self.features.copy()
        invalid_data.loc[0, "total_attempts"] = np.nan

        with self.assertRaises(ValueError):
            self.detector.train(invalid_data)

    def test_invalid_contamination(self):
        with self.assertRaises(ValueError):
            AuthenticationAnomalyDetector(
                contamination=0
            )

    def test_invalid_estimators(self):
        with self.assertRaises(ValueError):
            AuthenticationAnomalyDetector(
                n_estimators=0
            )

    def test_save_and_load_model(self):
        self.detector.train(self.features)

        with tempfile.TemporaryDirectory() as temp_dir:
            model_path = Path(temp_dir) / "model.joblib"

            self.detector.save(str(model_path))

            loaded_detector = (
                AuthenticationAnomalyDetector.load(
                    str(model_path)
                )
            )

            self.assertTrue(loaded_detector.is_trained)

            results = loaded_detector.predict(self.features)

            self.assertEqual(
                len(results),
                len(self.features),
            )

    def test_missing_model_file(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            model_path = Path(temp_dir) / "missing.joblib"

            with self.assertRaises(FileNotFoundError):
                AuthenticationAnomalyDetector.load(
                    str(model_path)
                )

    def test_prediction_with_wrong_columns(self):
        self.detector.train(self.features)

        invalid_data = self.features.rename(
            columns={
                "total_attempts": "attempt_count"
            }
        )

        with self.assertRaises(ValueError):
            self.detector.predict(invalid_data)

    def test_save_untrained_model(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            model_path = Path(temp_dir) / "model.joblib"

            with self.assertRaises(RuntimeError):
                self.detector.save(str(model_path))


if __name__ == "__main__":
    unittest.main()
