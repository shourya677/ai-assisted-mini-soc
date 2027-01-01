import csv
import gzip
from collections import Counter
from pathlib import Path

WINDOW_SECONDS = 300

REDTEAM_FILE = Path(
    r"C:\Users\Shourya\Documents\Downloads\redteam.txt.gz"
)

AUTHENTICATION_MAX_TIMESTAMP = 2_556_900


def inspect_distribution():
    label_counts = Counter()

    with gzip.open(
        REDTEAM_FILE,
        "rt",
        encoding="utf-8",
        newline="",
    ) as file:

        reader = csv.reader(file)

        for row in reader:
            if len(row) != 4:
                continue

            timestamp = int(row[0])

            window_start = (
                timestamp // WINDOW_SECONDS
            ) * WINDOW_SECONDS

            label_counts[window_start] += 1

    timestamps = sorted(label_counts)

    if not timestamps:
        raise ValueError("No valid Red-Team labels found.")

    total_events = sum(label_counts.values())
    total_positive_windows = len(timestamps)

    # Candidate chronological split at 70% of the
    # authentication timeline.
    split_timestamp = int(
        AUTHENTICATION_MAX_TIMESTAMP * 0.70
    )

    split_timestamp = (
        split_timestamp // WINDOW_SECONDS
    ) * WINDOW_SECONDS

    train_windows = [
        timestamp for timestamp in timestamps
        if timestamp < split_timestamp
    ]

    test_windows = [
        timestamp for timestamp in timestamps
        if timestamp >= split_timestamp
    ]

    train_events = sum(
        label_counts[timestamp]
        for timestamp in train_windows
    )

    test_events = sum(
        label_counts[timestamp]
        for timestamp in test_windows
    )

    print("=" * 65)
    print("RED-TEAM CHRONOLOGICAL DISTRIBUTION")
    print("=" * 65)

    print(f"Total Red-Team events: {total_events:,}")
    print(f"Unique positive windows: {total_positive_windows:,}")

    print(f"\nEarliest positive window: {timestamps[0]}")
    print(f"Latest positive window: {timestamps[-1]}")

    print("\nCandidate chronological split")
    print(f"Split timestamp: {split_timestamp}")
    print("Training period: Before split timestamp")
    print("Testing period: From split timestamp onward")

    print("\nTRAINING PERIOD")
    print(f"Positive windows: {len(train_windows):,}")
    print(f"Red-Team events: {train_events:,}")

    print("\nTESTING PERIOD")
    print(f"Positive windows: {len(test_windows):,}")
    print(f"Red-Team events: {test_events:,}")

    print("\nPOSITIVE WINDOW DISTRIBUTION")

    if total_positive_windows:
        print(
            "Training percentage: "
            f"{len(train_windows) / total_positive_windows * 100:.2f}%"
        )
        print(
            "Testing percentage: "
            f"{len(test_windows) / total_positive_windows * 100:.2f}%"
        )

    print("\n" + "=" * 65)


if __name__ == "__main__":
    inspect_distribution()
