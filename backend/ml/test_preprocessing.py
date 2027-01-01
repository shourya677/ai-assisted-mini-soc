import unittest

import pandas as pd

from backend.ml.preprocessing import (
    preprocess_authentication_data,
)


class TestAuthenticationPreprocessing(unittest.TestCase):

    def create_sample_data(self):
        return pd.DataFrame({
            "time": ["1", "2", "?", "4", "5"],
            "source_user": [
                "U1@DOM1",
                "U2@DOM1",
                "U3@DOM1",
                "U4@DOM1",
                "?",
            ],
            "destination_user": [
                "U2@DOM1",
                "U3@DOM1",
                "U4@DOM1",
                "U5@DOM1",
                "U6@DOM1",
            ],
            "source_computer": [
                "C1", "C2", "C3", "C4", "C5"
            ],
            "destination_computer": [
                "C2", "C3", "C4", "C5", "C6"
            ],
            "authentication_type": [
                "Kerberos", "NTLM", "Kerberos", "NTLM", "Kerberos"
            ],
            "logon_type": [
                "Interactive", "Network", "Service",
                "Interactive", "Network"
            ],
            "orientation": [
                "LogOn", "LogOn", "LogOn", "LogOff", "LogOn"
            ],
            "success": [
                "Success", "Failure", "Success", "?", "success"
            ],
        })

    def test_invalid_timestamp_is_removed(self):
        result = preprocess_authentication_data(
            self.create_sample_data()
        )

        self.assertNotIn("?", result["time"].astype(str).tolist())

    def test_missing_outcome_is_removed(self):
        result = preprocess_authentication_data(
            self.create_sample_data()
        )

        self.assertTrue(result["success"].notna().all())

    def test_outcomes_are_normalized(self):
        result = preprocess_authentication_data(
            self.create_sample_data()
        )

        self.assertTrue(
            set(result["success"]).issubset(
                {"Success", "Failure"}
            )
        )

    def test_timestamp_is_numeric(self):
        result = preprocess_authentication_data(
            self.create_sample_data()
        )

        self.assertTrue(
            pd.api.types.is_numeric_dtype(result["time"])
        )

    def test_missing_other_fields_are_preserved(self):
        result = preprocess_authentication_data(
            self.create_sample_data()
        )

        self.assertTrue(
            result["source_user"].isna().any()
        )

    def test_empty_dataframe(self):
        result = preprocess_authentication_data(
            pd.DataFrame()
        )

        self.assertTrue(result.empty)

    def test_missing_required_column(self):
        dataframe = self.create_sample_data().drop(
            columns=["success"]
        )

        with self.assertRaises(ValueError):
            preprocess_authentication_data(dataframe)

    def test_invalid_input_type(self):
        with self.assertRaises(TypeError):
            preprocess_authentication_data("invalid data")


if __name__ == "__main__":
    unittest.main()
