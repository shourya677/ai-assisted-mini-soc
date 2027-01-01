from pathlib import Path
import gzip

import numpy as np
import pandas as pd
import pyarrow.parquet as pq


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

PARQUET_FILE = Path(
    r"D:\SOC_ML_Data\processed_features\authentication_overlap.parquet"
)

REDTEAM_FILE = Path(
    r"C:\Users\Shourya\Documents\Downloads\redteam.txt.gz"
)

SPLIT_TIMESTAMP = 150600
TEST_START_TIMESTAMP = 1072200
WINDOW_SECONDS = 300

BATCH_SIZE = 100_000

METADATA_COLUMNS = [
    "window_start",
    "source_user",
    "source_computer",
]


# --------------------------------------------------
# LOAD RED-TEAM POSITIVE LABELS
# --------------------------------------------------

def load_positive_keys():

    positive_keys = set()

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

            window_start = (
                timestamp // WINDOW_SECONDS
            ) * WINDOW_SECONDS

            positive_keys.add(
                (window_start, user, source_computer)
            )

    return positive_keys


# --------------------------------------------------
# INSPECT THREE-WAY CHRONOLOGICAL SPLIT
# --------------------------------------------------

def inspect_split(positive_keys):

    parquet_file = pq.ParquetFile(PARQUET_FILE)

    counts = {
        "training": {"total": 0, "positive": 0},
        "validation": {"total": 0, "positive": 0},
        "testing": {"total": 0, "positive": 0},
    }

    total_scanned = 0
    batch_number = 0

    print("\nScanning Parquet feature rows...")

    for batch in parquet_file.iter_batches(
        batch_size=BATCH_SIZE,
        columns=METADATA_COLUMNS
    ):

        dataframe = batch.to_pandas()

        timestamps = dataframe["window_start"].to_numpy()

        positive_mask = np.fromiter(
            (
                (timestamp, user, computer) in positive_keys
                for timestamp, user, computer in zip(
                    dataframe["window_start"],
                    dataframe["source_user"],
                    dataframe["source_computer"],
                )
            ),
            dtype=bool,
            count=len(dataframe),
        )

        training_mask = timestamps < SPLIT_TIMESTAMP

        validation_mask = (
            (timestamps >= SPLIT_TIMESTAMP)
            & (timestamps < TEST_START_TIMESTAMP)
        )

        testing_mask = timestamps >= TEST_START_TIMESTAMP

        periods = {
            "training": training_mask,
            "validation": validation_mask,
            "testing": testing_mask,
        }

        for period, mask in periods.items():

            counts[period]["total"] += int(mask.sum())

            counts[period]["positive"] += int(
                (mask & positive_mask).sum()
            )

        total_scanned += len(dataframe)
        batch_number += 1

        if batch_number % 100 == 0:
            print(
                f"Scanned {total_scanned:,} feature rows..."
            )

    # --------------------------------------------------
    # DISPLAY RESULTS
    # --------------------------------------------------

    print("\n" + "=" * 65)
    print("THREE-WAY CHRONOLOGICAL SPLIT INSPECTION")
    print("=" * 65)

    print(f"\nTotal feature rows scanned: {total_scanned:,}")
    print(f"Unique Red-Team keys: {len(positive_keys):,}")

    print("\n" + "=" * 65)
    print("PERIOD-WISE FEATURE ROW COUNTS")
    print("=" * 65)

    total_positive = 0

    for period in ["training", "validation", "testing"]:

        total = counts[period]["total"]
        positive = counts[period]["positive"]
        unlabelled = total - positive

        total_positive += positive

        positive_percentage = (
            positive / total * 100
            if total else 0
        )

        print(f"\n{period.upper()} PERIOD")
        print(f"Total feature rows: {total:,}")
        print(f"Known positive rows: {positive:,}")
        print(f"Unlabelled rows: {unlabelled:,}")
        print(
            f"Known positive percentage: "
            f"{positive_percentage:.6f}%"
        )

    print("\n" + "=" * 65)
    print("FINAL VALIDATION CHECK")
    print("=" * 65)

    print(f"Matched positive feature rows: {total_positive:,}")
    print(f"Unique Red-Team keys: {len(positive_keys):,}")

    if total_positive == len(positive_keys):
        print("PASS: All positive keys are represented exactly once.")
    else:
        print(
            "REVIEW REQUIRED: Positive feature-row count "
            "does not equal the number of unique Red-Team keys."
        )

    if counts["training"]["positive"] == 0:
        print("PASS: Training period contains zero known positives.")
    else:
        print("WARNING: Training period contains known positives.")

    if counts["validation"]["positive"] > 0:
        print("PASS: Validation period contains known positives.")
    else:
        print("WARNING: Validation period has no known positives.")

    if counts["testing"]["positive"] > 0:
        print("PASS: Testing period contains known positives.")
    else:
        print("WARNING: Testing period has no known positives.")


# --------------------------------------------------
# MAIN
# --------------------------------------------------

def main():

    if not PARQUET_FILE.exists():
        raise FileNotFoundError(PARQUET_FILE)

    if not REDTEAM_FILE.exists():
        raise FileNotFoundError(REDTEAM_FILE)

    print("=" * 65)
    print("CHRONOLOGICAL THREE-WAY SPLIT INSPECTION")
    print("=" * 65)

    print("\nLoading Red-Team labels...")

    positive_keys = load_positive_keys()

    print(f"Unique Red-Team keys: {len(positive_keys):,}")

    inspect_split(positive_keys)


if __name__ == "__main__":
    main()
