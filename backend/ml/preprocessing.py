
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


def preprocess_authentication_data(
    dataframe: pd.DataFrame,
) -> pd.DataFrame:
    """
    Clean and normalize a LANL authentication-data chunk.

    Operations:
    1. Validate required columns.
    2. Replace '?' and empty strings with missing values.
    3. Convert timestamps to numeric values.
    4. Normalize authentication outcomes.
    5. Remove records with invalid timestamps or outcomes.
    """

    if not isinstance(dataframe, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame")

    if dataframe.empty:
        return pd.DataFrame(columns=AUTH_COLUMNS)

    missing_columns = [
        column
        for column in AUTH_COLUMNS
        if column not in dataframe.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    cleaned = dataframe[AUTH_COLUMNS].copy()

    # Normalize whitespace and missing-value representations.
    for column in AUTH_COLUMNS:
        cleaned[column] = (
            cleaned[column]
            .astype("string")
            .str.strip()
        )

        cleaned[column] = cleaned[column].replace(
            ["", "?"],
            pd.NA,
        )

    # Convert timestamps into numeric values.
    cleaned["time"] = pd.to_numeric(
        cleaned["time"],
        errors="coerce",
    )

    # IMPORTANT: LANL uses "Fail", not only "Failure".
    outcome_mapping = {
        "success": "Success",
        "fail": "Failure",
        "failure": "Failure",
    }

    cleaned["success"] = (
        cleaned["success"]
        .str.lower()
        .map(outcome_mapping)
    )

    # Remove records that cannot be used reliably.
    cleaned = cleaned.dropna(
        subset=["time", "success"]
    )

    return cleaned.reset_index(drop=True)


if __name__ == "__main__":
    print("LANL preprocessing module is ready.")
