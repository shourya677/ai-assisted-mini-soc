from pathlib import Path
import math

import numpy as np
import pandas as pd
import pyarrow.parquet as pq


PARQUET_FILE = Path(
    r"D:\SOC_ML_Data\processed_features\pilot_250_batches.parquet"
)

BATCH_SIZE = 100_000

METADATA_COLUMNS = [
    "window_start",
    "source_user",
    "source_computer",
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


def inspect_parquet():
    print("=" * 65)
    print("LANL PARQUET DATASET QUALITY INSPECTION")
    print("=" * 65)

    if not PARQUET_FILE.exists():
        raise FileNotFoundError(
            f"Parquet dataset not found: {PARQUET_FILE}"
        )

    parquet = pq.ParquetFile(PARQUET_FILE)

    total_rows = parquet.metadata.num_rows
    total_row_groups = parquet.metadata.num_row_groups

    print(f"File: {PARQUET_FILE}")
    print(f"File size: {PARQUET_FILE.stat().st_size / (1024 ** 2):.2f} MB")
    print(f"Total rows: {total_rows:,}")
    print(f"Row groups: {total_row_groups}")
    print(f"Columns: {parquet.schema.names}")

    expected_columns = METADATA_COLUMNS + NUMERIC_FEATURES

    if parquet.schema.names != expected_columns:
        raise ValueError(
            "Unexpected dataset columns.\n"
            f"Expected: {expected_columns}\n"
            f"Found: {parquet.schema.names}"
        )

    missing_counts = {column: 0 for column in expected_columns}
    infinite_counts = {column: 0 for column in NUMERIC_FEATURES}

    stats = {
        column: {
            "count": 0,
            "sum": 0.0,
            "sum_squares": 0.0,
            "min": math.inf,
            "max": -math.inf,
        }
        for column in NUMERIC_FEATURES
    }

    duplicate_rows_within_batches = 0
    success_total = 0.0
    failure_total = 0.0
    attempts_total = 0.0

    processed_rows = 0
    batch_count = 0

    print("\nStarting batch inspection...")

    for record_batch in parquet.iter_batches(
        batch_size=BATCH_SIZE
    ):
        dataframe = record_batch.to_pandas()
        batch_count += 1
        processed_rows += len(dataframe)

        duplicate_rows_within_batches += int(
            dataframe.duplicated().sum()
        )

        for column in expected_columns:
            missing_counts[column] += int(
                dataframe[column].isna().sum()
            )

        for column in NUMERIC_FEATURES:
            values = pd.to_numeric(
                dataframe[column],
                errors="coerce"
            ).to_numpy(dtype=np.float64)

            finite_mask = np.isfinite(values)

            infinite_counts[column] += int(
                np.isinf(values).sum()
            )

            finite_values = values[finite_mask]

            if finite_values.size == 0:
                continue

            current = stats[column]

            current["count"] += int(finite_values.size)
            current["sum"] += float(finite_values.sum())
            current["sum_squares"] += float(
                np.square(finite_values).sum()
            )
            current["min"] = min(
                current["min"],
                float(finite_values.min())
            )
            current["max"] = max(
                current["max"],
                float(finite_values.max())
            )

        success_total += float(
            dataframe["successful_attempts"].sum()
        )
        failure_total += float(
            dataframe["failed_attempts"].sum()
        )
        attempts_total += float(
            dataframe["total_attempts"].sum()
        )

        if batch_count % 10 == 0:
            print(
                f"Processed {processed_rows:,} / "
                f"{total_rows:,} rows"
            )

    print("\n" + "=" * 65)
    print("DATASET QUALITY RESULTS")
    print("=" * 65)

    print(f"Rows inspected: {processed_rows:,}")
    print(f"Batches inspected: {batch_count}")

    print("\n1. MISSING VALUES")

    for column, count in missing_counts.items():
        print(f"{column}: {count:,}")

    print("\n2. INFINITE VALUES")

    for column, count in infinite_counts.items():
        print(f"{column}: {count:,}")

    print("\n3. NUMERICAL FEATURE STATISTICS")

    for column, values in stats.items():
        count = values["count"]

        print(f"\nFeature: {column}")

        if count == 0:
            print("No finite values available.")
            continue

        mean = values["sum"] / count

        variance = (
            values["sum_squares"] / count
        ) - (mean ** 2)

        std_dev = math.sqrt(max(variance, 0.0))

        print(f"Count: {count:,}")
        print(f"Minimum: {values['min']:.6f}")
        print(f"Maximum: {values['max']:.6f}")
        print(f"Mean: {mean:.6f}")
        print(f"Standard deviation: {std_dev:.6f}")

    print("\n4. AUTHENTICATION OUTCOME TOTALS")

    print(f"Total attempts: {attempts_total:,.0f}")
    print(f"Successful attempts: {success_total:,.0f}")
    print(f"Failed attempts: {failure_total:,.0f}")

    if attempts_total > 0:
        print(
            "Overall failure ratio: "
            f"{failure_total / attempts_total:.6f}"
        )

    print("\n5. DUPLICATE ROW CHECK")

    print(
        "Duplicate rows within individual batches: "
        f"{duplicate_rows_within_batches:,}"
    )

    print(
        "Note: Duplicate checking is batch-local; "
        "duplicates across different batches are not counted."
    )

    print("\n" + "=" * 65)
    print("INSPECTION COMPLETED")
    print("=" * 65)


if __name__ == "__main__":
    inspect_parquet()
