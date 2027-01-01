from pathlib import Path
import gzip

import numpy as np
import pandas as pd
import pyarrow.parquet as pq


PARQUET_FILE = Path(
    r"D:\SOC_ML_Data\processed_features\authentication_overlap.parquet"
)

REDTEAM_FILE = Path(
    r"C:\Users\Shourya\Documents\Downloads\redteam.txt.gz"
)

SPLIT_TIMESTAMP = 150600
WINDOW_SECONDS = 300

BATCH_SIZE = 100_000
UNLABELLED_SAMPLE_LIMIT = 50_000

FEATURE_COLUMNS = [
    "total_attempts",
    "failed_attempts",
    "successful_attempts",
    "failure_ratio",
    "unique_destination_users",
    "unique_destination_computers",
    "unique_authentication_types",
    "unique_logon_types",
]


def load_positive_keys():
    keys = set()

    with gzip.open(
        REDTEAM_FILE,
        "rt",
        encoding="utf-8"
    ) as file:

        for line in file:
            parts = line.strip().split(",")

            if len(parts) != 4:
                continue

            timestamp, user, source_computer, _ = parts

            try:
                timestamp = int(timestamp)
            except ValueError:
                continue

            window = (
                timestamp // WINDOW_SECONDS
            ) * WINDOW_SECONDS

            keys.add((window, user, source_computer))

    return keys


def main():
    if not PARQUET_FILE.exists():
        raise FileNotFoundError(PARQUET_FILE)

    if not REDTEAM_FILE.exists():
        raise FileNotFoundError(REDTEAM_FILE)

    print("=" * 65)
    print("FEATURE DISTRIBUTION ANALYSIS")
    print("=" * 65)

    positive_keys = load_positive_keys()

    print(f"\nUnique Red-Team keys: {len(positive_keys)}")

    parquet_file = pq.ParquetFile(PARQUET_FILE)

    positive_parts = []
    unlabelled_parts = []

    unlabelled_seen = 0

    test_unlabelled_count = 131_692_478

    stride = max(
        1,
        test_unlabelled_count // UNLABELLED_SAMPLE_LIMIT
    )

    rows_scanned = 0
    positive_rows = 0

    columns = [
        "window_start",
        "source_user",
        "source_computer",
    ] + FEATURE_COLUMNS

    print("\nScanning Parquet dataset...")

    for batch in parquet_file.iter_batches(
        batch_size=BATCH_SIZE,
        columns=columns,
    ):
        dataframe = batch.to_pandas()

        rows_scanned += len(dataframe)

        timestamps = dataframe["window_start"].to_numpy()

        test_mask = timestamps >= SPLIT_TIMESTAMP

        if not test_mask.any():
            continue

        test_data = dataframe.loc[test_mask].copy()

        positive_mask = np.fromiter(
            (
                (timestamp, user, computer) in positive_keys
                for timestamp, user, computer in zip(
                    test_data["window_start"],
                    test_data["source_user"],
                    test_data["source_computer"],
                )
            ),
            dtype=bool,
            count=len(test_data),
        )

        positive_data = test_data.loc[positive_mask]

        if not positive_data.empty:
            positive_parts.append(
                positive_data[FEATURE_COLUMNS].copy()
            )

        positive_rows += len(positive_data)

        unlabelled_data = test_data.loc[~positive_mask]

        if not unlabelled_data.empty:
            positions = np.arange(
                unlabelled_seen,
                unlabelled_seen + len(unlabelled_data)
            )

            selected = unlabelled_data.iloc[
                np.flatnonzero(positions % stride == 0)
            ]

            if not selected.empty:
                unlabelled_parts.append(
                    selected[FEATURE_COLUMNS].copy()
                )

            unlabelled_seen += len(unlabelled_data)

    if not positive_parts or not unlabelled_parts:
        raise RuntimeError("Could not extract both comparison groups.")

    positive_df = pd.concat(
        positive_parts,
        ignore_index=True
    )

    unlabelled_df = pd.concat(
        unlabelled_parts,
        ignore_index=True
    )

    print("\nExtraction completed.")
    print(f"Rows scanned: {rows_scanned:,}")
    print(f"Known positive rows: {len(positive_df):,}")
    print(f"Unlabelled sample rows: {len(unlabelled_df):,}")

    print("\n" + "=" * 65)
    print("FEATURE COMPARISON")
    print("=" * 65)

    results = []

    for feature in FEATURE_COLUMNS:
        positive_values = positive_df[feature].astype(float)
        unlabelled_values = unlabelled_df[feature].astype(float)

        positive_mean = positive_values.mean()
        unlabelled_mean = unlabelled_values.mean()

        positive_median = positive_values.median()
        unlabelled_median = unlabelled_values.median()

        positive_std = positive_values.std()
        unlabelled_std = unlabelled_values.std()

        pooled_std = np.sqrt(
            (
                positive_std ** 2
                + unlabelled_std ** 2
            ) / 2
        )

        standardized_difference = (
            (positive_mean - unlabelled_mean) / pooled_std
            if pooled_std > 0
            else 0.0
        )

        results.append({
            "feature": feature,
            "positive_mean": positive_mean,
            "unlabelled_mean": unlabelled_mean,
            "positive_median": positive_median,
            "unlabelled_median": unlabelled_median,
            "positive_std": positive_std,
            "unlabelled_std": unlabelled_std,
            "standardized_difference": standardized_difference,
        })

    result_df = pd.DataFrame(results)

    print(
        result_df.to_string(
            index=False,
            float_format=lambda value: f"{value:.6f}"
        )
    )

    output_file = Path(
        r"D:\SOC_ML_Data\experiment_results\feature_comparison.csv"
    )

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    result_df.to_csv(
        output_file,
        index=False
    )

    print("\nResults saved to:")
    print(output_file)

    print("\nAnalysis completed.")

    print(
        "\nNote: Unlabelled rows are not confirmed benign."
    )


if __name__ == "__main__":
    main()
