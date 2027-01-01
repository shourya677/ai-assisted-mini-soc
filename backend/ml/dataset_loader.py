
from pathlib import Path
import pandas as pd


AUTH_COLUMNS = [
    "time",
    "source_user",
    "destination_user",
    "source_computer",
    "destination_computer",
    "authentication_type",
    "logon_type",
    "orientation",
    "success",
]

REDTEAM_COLUMNS = [
    "time",
    "user",
    "source_computer",
    "destination_computer",
]


def load_authentication_data(
    file_path: str,
    chunksize: int = 100_000,
):
    """
    Load LANL authentication records in chunks.

    Preserve literal values such as 'Fail'.
    Missing-value normalization is handled by preprocessing.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Authentication dataset not found: {path}"
        )

    if not path.is_file():
        raise ValueError(
            f"Expected a dataset file, received: {path}"
        )

    if chunksize <= 0:
        raise ValueError("chunksize must be greater than zero")

    return pd.read_csv(
        path,
        sep=",",
        header=None,
        names=AUTH_COLUMNS,
        chunksize=chunksize,
        compression="infer",
        on_bad_lines="error",
        dtype="string",
        keep_default_na=False,
    )


def load_redteam_labels(file_path: str) -> pd.DataFrame:
    """
    Load LANL red-team activity labels separately.

    These labels are reserved for model evaluation.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Red-team dataset not found: {path}"
        )

    if not path.is_file():
        raise ValueError(
            f"Expected a dataset file, received: {path}"
        )

    labels = pd.read_csv(
        path,
        sep=",",
        header=None,
        names=REDTEAM_COLUMNS,
        compression="infer",
        on_bad_lines="error",
        dtype="string",
        keep_default_na=False,
    )

    if labels.empty:
        raise ValueError("Red-team dataset is empty")

    return labels


if __name__ == "__main__":
    print("LANL dataset loader module is ready.")
