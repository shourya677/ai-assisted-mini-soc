from pathlib import Path
import gzip

import pyarrow.parquet as pq


AUTH_FEATURES = Path(
    r"D:\SOC_ML_Data\processed_features\authentication_overlap.parquet"
)

REDTEAM_FILE = Path(
    r"C:\Users\Shourya\Documents\Downloads\redteam.txt.gz"
)

# First known Red-Team positive window.
SPLIT_TIMESTAMP = 150600

WINDOW_SECONDS = 300

FEATURE_BATCH_SIZE = 100_000


def load_positive_keys():
    positive_keys = set()

    with gzip.open(
        REDTEAM_FILE,
        "rt",
        encoding="utf-8"
    ) as file:

        for line_number, line in enumerate(file, start=1):
            parts = line.strip().split(",")

            if len(parts) != 4:
                continue

            timestamp, user, source_computer, destination_computer = parts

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


def inspect_split():
    print("=" * 65)
    print("CHRONOLOGICAL EVALUATION SPLIT INSPECTION")
    print("=" * 65)

    if not AUTH_FEATURES.exists():
        raise FileNotFoundError(AUTH_FEATURES)

    if not REDTEAM_FILE.exists():
        raise FileNotFoundError(REDTEAM_FILE)

    positive_keys = load_positive_keys()

    print(f"\nUnique Red-Team positive keys: {len(positive_keys)}")
    print(f"Training ends before: {SPLIT_TIMESTAMP}")
    print(f"Testing starts at: {SPLIT_TIMESTAMP}")

    parquet_file = pq.ParquetFile(AUTH_FEATURES)

    train_rows = 0
    test_rows = 0

    train_positive = 0
    test_positive = 0

    train_unlabelled = 0
    test_unlabelled = 0

    for batch in parquet_file.iter_batches(
        batch_size=FEATURE_BATCH_SIZE,
        columns=[
            "window_start",
            "source_user",
            "source_computer",
        ],
    ):
        data = batch.to_pydict()

        for timestamp, user, computer in zip(
            data["window_start"],
            data["source_user"],
            data["source_computer"],
        ):
            key = (timestamp, user, computer)
            is_positive = key in positive_keys

            if timestamp < SPLIT_TIMESTAMP:
                train_rows += 1

                if is_positive:
                    train_positive += 1
                else:
                    train_unlabelled += 1

            else:
                test_rows += 1

                if is_positive:
                    test_positive += 1
                else:
                    test_unlabelled += 1

    print("\n" + "=" * 65)
    print("TRAINING PERIOD")
    print("=" * 65)

    print(f"Total feature rows: {train_rows:,}")
    print(f"Known positive rows: {train_positive:,}")
    print(f"Unlabelled rows: {train_unlabelled:,}")

    print("\n" + "=" * 65)
    print("TESTING PERIOD")
    print("=" * 65)

    print(f"Total feature rows: {test_rows:,}")
    print(f"Known positive rows: {test_positive:,}")
    print(f"Unlabelled rows: {test_unlabelled:,}")

    print("\n" + "=" * 65)
    print("VERIFICATION")
    print("=" * 65)

    print(
        "Training positive rows:",
        train_positive
    )

    print(
        "Testing positive rows:",
        test_positive
    )

    print(
        "Total feature rows:",
        train_rows + test_rows
    )

    print("\nInspection completed.")


if __name__ == "__main__":
    inspect_split()
