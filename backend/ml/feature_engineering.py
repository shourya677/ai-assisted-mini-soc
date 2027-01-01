import pandas as pd


REQUIRED_COLUMNS = [
    "time",
    "source_user",
    "destination_user",
    "source_computer",
    "destination_computer",
    "authentication_type",
    "logon_type",
    "success",
]

NUMERIC_FEATURES = [
    "total_attempts",
    "failed_attempts",
    "successful_attempts",
    "failure_ratio",
    "unique_destination_users",
    "unique_destination_computers",
    "unique_authentication_types",
    "unique_logon_types",
]


def build_authentication_features(
    dataframe: pd.DataFrame,
    window_seconds: int = 300,
) -> pd.DataFrame:
    """
    Convert cleaned LANL authentication events into
    behavioural features grouped by source user,
    source computer, and fixed time windows.

    The default window is five minutes.

    Returns one feature row per source-user,
    source-computer, and time-window combination.
    """

    if not isinstance(dataframe, pd.DataFrame):
        raise TypeError("Input must be a pandas DataFrame")

    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than zero")

    if dataframe.empty:
        return pd.DataFrame(
            columns=[
                "window_start",
                "source_user",
                "source_computer",
                *NUMERIC_FEATURES,
            ]
        )

    missing_columns = [
        column
        for column in REQUIRED_COLUMNS
        if column not in dataframe.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {missing_columns}"
        )

    data = dataframe[REQUIRED_COLUMNS].copy()

    data["time"] = pd.to_numeric(
        data["time"],
        errors="coerce",
    )

    data = data.dropna(
        subset=[
            "time",
            "source_user",
            "source_computer",
            "success",
        ]
    )

    data = data[
        data["success"].isin(["Success", "Failure"])
    ].copy()

    if data.empty:
        return pd.DataFrame(
            columns=[
                "window_start",
                "source_user",
                "source_computer",
                *NUMERIC_FEATURES,
            ]
        )

    # Assign each event to a fixed time window.
    data["window_start"] = (
        (data["time"] // window_seconds)
        * window_seconds
    ).astype("int64")

    # Convert authentication outcomes into numeric indicators.
    data["failed_indicator"] = (
        data["success"] == "Failure"
    ).astype("int64")

    data["successful_indicator"] = (
        data["success"] == "Success"
    ).astype("int64")

    group_columns = [
        "window_start",
        "source_user",
        "source_computer",
    ]

    grouped = data.groupby(
        group_columns,
        dropna=False,
        sort=True,
    )

    features = grouped.agg(
        total_attempts=("success", "size"),
        failed_attempts=("failed_indicator", "sum"),
        successful_attempts=("successful_indicator", "sum"),
        unique_destination_users=("destination_user", "nunique"),
        unique_destination_computers=("destination_computer", "nunique"),
        unique_authentication_types=("authentication_type", "nunique"),
        unique_logon_types=("logon_type", "nunique"),
    ).reset_index()

    # Calculate the authentication failure ratio.
    features["failure_ratio"] = (
        features["failed_attempts"]
        / features["total_attempts"]
    )

    # Ensure model features are numeric.
    features[NUMERIC_FEATURES] = (
        features[NUMERIC_FEATURES].astype("float64")
    )

    return features[
        [
            "window_start",
            "source_user",
            "source_computer",
            *NUMERIC_FEATURES,
        ]
    ]


if __name__ == "__main__":
    print("Authentication feature engineering module is ready.")
