import unittest

import pandas as pd

from backend.ml.feature_engineering import (
    NUMERIC_FEATURES,
    build_authentication_features,
)


class TestFeatureEngineering(unittest.TestCase):

    def setUp(self):
        self.data = pd.DataFrame({
            "time": ["10", "20", "30", "400"],
            "source_user": [
                "U1", "U1", "U1", "U1"
            ],
            "destination_user": [
                "U2", "U3", "U2", "U4"
            ],
            "source_computer": [
                "C1", "C1", "C1", "C1"
            ],
            "destination_computer": [
                "C2", "C3", "C2", "C4"
            ],
            "authentication_type": [
                "Kerberos", "Kerberos", "NTLM", "NTLM"
            ],
            "logon_type": [
                "Interactive", "Network",
                "Interactive", "Service"
            ],
            "orientation": [
                "LogOn", "LogOn", "LogOn", "LogOn"
            ],
            "success": [
                "Success", "Failure", "Failure", "Success"
            ],
        })

    def test_feature_columns(self):
        result = build_authentication_features(self.data)

        for column in NUMERIC_FEATURES:
            self.assertIn(column, result.columns)

    def test_total_attempts(self):
        result = build_authentication_features(self.data)

        self.assertEqual(
            result.iloc[0]["total_attempts"],
            3,
        )

    def test_failed_attempts(self):
        result = build_authentication_features(self.data)

        self.assertEqual(
            result.iloc[0]["failed_attempts"],
            2,
        )

    def test_successful_attempts(self):
        result = build_authentication_features(self.data)

        self.assertEqual(
            result.iloc[0]["successful_attempts"],
            1,
        )

    def test_failure_ratio(self):
        result = build_authentication_features(self.data)

        self.assertAlmostEqual(
            result.iloc[0]["failure_ratio"],
            2 / 3,
        )

    def test_unique_destination_users(self):
        result = build_authentication_features(self.data)

        self.assertEqual(
            result.iloc[0]["unique_destination_users"],
            2,
        )

    def test_time_window_grouping(self):
        result = build_authentication_features(self.data)

        self.assertEqual(len(result), 2)

    def test_empty_dataframe(self):
        result = build_authentication_features(
            pd.DataFrame()
        )

        self.assertTrue(result.empty)

    def test_invalid_window_size(self):
        with self.assertRaises(ValueError):
            build_authentication_features(
                self.data,
                window_seconds=0,
            )

    def test_invalid_input_type(self):
        with self.assertRaises(TypeError):
            build_authentication_features("invalid")

    def test_missing_required_column(self):
        invalid_data = self.data.drop(
            columns=["source_user"]
        )

        with self.assertRaises(ValueError):
            build_authentication_features(invalid_data)


if __name__ == "__main__":
    unittest.main()
