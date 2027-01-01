import csv
import gzip
from pathlib import Path

import pyarrow.parquet as pq


# ============================================================
# CONFIGURATION
# ============================================================

REDTEAM_FILE = Path(
    r"C:\Users\Shourya\Documents\Downloads\redteam.txt.gz"
)

FEATURE_FILE = Path(
    r"D:\SOC_ML_Data\processed_features\authentication_overlap.parquet"
)

WINDOW_SECONDS = 300
CHUNK_SIZE = 100_000

# Training must end before the first known Red-Team activity.
TRAIN_END = 150_600


def load_redteam_keys():
    """Load unique Red-Team feature keys."""

    keys = set()

    with gzip.open(
        REDTEAM_FILE,
        "rt",
        encoding="utf-8",
        newline=""
    ) as file:

        reader = csv.reader(file)

        for row in reader:
            if len(row) != 4:
                continue

            timestamp, user, source_computer, _ = row

            try:
                timestamp = int(timestamp)
            except ValueError:
                continue

            window_start = (
                timestamp // WINDOW_SECONDS
            ) * WINDOW_SECONDS

            keys.add(
                (window_start, user, source_computer)
            )

    return keys


def inspect_timeline():
    print("=" * 65)
    print("CHRONOLOGICAL POSITIVE LABEL INSPECTION")
    print("=" * 65)

    if not REDTEAM_FILE.exists():
        raise FileNotFoundError(REDTEAM_FILE)

    if not FEATURE_FILE.exists():
        raise FileNotFoundError(FEATURE_FILE)

    positive_keys = load_redteam_keys()

    print(f"\nUnique Red-Team keys: {len(positive_keys):,}")

    matched_keys = set()

    parquet_file = pq.ParquetFile(FEATURE_FILE)

    for batch in parquet_file.iter_batches(
        batch_size=CHUNK_SIZE,
        columns=[
            "window_start",
            "source_user",
            "source_computer",
        ],
    ):
        dataframe = batch.to_pandas()

        for row in dataframe.itertuples(index=False):
            key = (
                int(row.window_start),
                str(row.source_user),
                str(row.source_computer),
            )

            if key in positive_keys:
                matched_keys.add(key)

    if matched_keys != positive_keys:
        missing = positive_keys - matched_keys
        raise RuntimeError(
            f"Label alignment failed. Missing keys: {len(missing)}"
        )

    positive_windows = sorted(
        key[0] for key in matched_keys
    )

    print(f"Matched positive keys: {len(matched_keys):,}")
    print(
        f"First positive window: {positive_windows[0]:,}"
    )
    print(
        f"Last positive window: {positive_windows[-1]:,}"
    )

    # Use the median positive window as the initial
    # validation/test boundary.
    median_index = len(positive_windows) // 2
    split_timestamp = positive_windows[median_index]

    validation_positives = sum(
        window < split_timestamp
        for window in positive_windows
    )

    test_positives = sum(
        window >= split_timestamp
        for window in positive_windows
    )

    print("\n" + "=" * 65)
    print("PROPOSED CHRONOLOGICAL SPLIT")
    print("=" * 65)

    print(
        f"Training: windows before {TRAIN_END:,}"
    )
    print(
        f"Validation: {TRAIN_END:,} to "
        f"{split_timestamp:,} (exclusive)"
    )
    print(
        f"Testing: windows >= {split_timestamp:,}"
    )

    print("\nKnown positive feature rows:")
    print(f"Training: 0 (before first known activity)")
    print(f"Validation: {validation_positives:,}")
    print(f"Testing: {test_positives:,}")

    print("\n" + "=" * 65)
    print("DECISION CHECK")
    print("=" * 65)

    if validation_positives < 20 or test_positives < 20:
        print(
            "WARNING: One period has fewer than 20 positives. "
            "We should inspect alternative split boundaries."
        )
    else:
        print(
            "The proposed split has positive labels in both "
            "validation and test periods."
        )

    print("\nDo not train or tune the model yet.")
    print("Review these counts before proceeding.")


if __name__ == "__main__":
    inspect_timeline()
