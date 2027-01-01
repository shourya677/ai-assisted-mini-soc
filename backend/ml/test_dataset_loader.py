import tempfile
import unittest
from pathlib import Path

from backend.ml.dataset_loader import (
    load_authentication_data,
    load_redteam_labels,
)


class TestDatasetLoader(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.directory = Path(self.temp_dir.name)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_load_authentication_data(self):
        file_path = self.directory / "auth.txt"

        file_path.write_text(
            "1,U1@DOM1,U2@DOM1,C1,C2,Kerberos,Interactive,"
            "LogOn,Success\n"
            "2,U3@DOM1,U4@DOM1,C3,C4,NTLM,Network,LogOn,Failure\n",
            encoding="utf-8",
        )

        chunks = load_authentication_data(
            str(file_path),
            chunksize=1,
        )

        first_chunk = next(chunks)

        self.assertEqual(len(first_chunk), 1)
        self.assertEqual(
            first_chunk.iloc[0]["source_user"],
            "U1@DOM1",
        )

    def test_load_redteam_labels(self):
        file_path = self.directory / "redteam.txt"

        file_path.write_text(
            "100,U1@DOM1,C1,C2\n",
            encoding="utf-8",
        )

        labels = load_redteam_labels(str(file_path))

        self.assertEqual(len(labels), 1)
        self.assertEqual(labels.iloc[0]["user"], "U1@DOM1")

    def test_missing_authentication_file(self):
        missing_path = self.directory / "missing.txt"

        with self.assertRaises(FileNotFoundError):
            load_authentication_data(str(missing_path))

    def test_missing_redteam_file(self):
        missing_path = self.directory / "missing.txt"

        with self.assertRaises(FileNotFoundError):
            load_redteam_labels(str(missing_path))


if __name__ == "__main__":
    unittest.main()
