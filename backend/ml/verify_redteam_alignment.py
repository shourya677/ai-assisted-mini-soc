import csv
import gzip
from collections import Counter
from pathlib import Path

import pandas as pd
import pyarrow.parquet as pq


AUTH_FILE = Path(
    r"D:\SOC_ML_Data\processed_features\authentication_overlap.parquet"
)

REDTEAM_FILE = Path(
    r"C:\Users\Shourya\Documents\Downloads\redteam.txt.gz"
)

WINDOW_SECONDS = 300
BATCH_SIZE = 100_000


def load_redteam_keys():
    label_counts = Counter()
    total_events = 0
    malformed = 0

    with gzip.open(
        REDTEAM_FILE,
        "rt",
        encoding="utf-8",
        newline="",
    ) as file:

        reader = csv.reader(file)

        for row in reader:
            if len(row) != 4:
                malformed += 1
                continue

            try:
                timestamp = int(row[0])
            except ValueError:
                malformed += 1
                continue

            user = row[1].strip()
            source_computer = row[2].strip()

            if not user or not source_computer:
                malformed += 1
                continue

            window_start = (
                timestamp // WINDOW_SECONDS
            ) * WINDOW_SECONDS

            key = (
                window_start,
                user,
                source_computer,
            )

            label_counts[key] += 1
            total_events += 1

    return label_counts, total_events, malformed


def verify_alignment():
    print("=" * 65)
    print("LANL RED-TEAM LABEL ALIGNMENT")
    print("=" * 65)

    if not AUTH_FILE.is_file():
        raise FileNotFoundError(AUTH_FILE)

    if not REDTEAM_FILE.is_file():
        raise FileNotFoundError(REDTEAM_FILE)

    label_counts, total_events, malformed = load_redteam_keys()

    label_keys = set(label_counts)

    print(f"Red-Team events: {total_events:,}")
    print(f"Unique label keys: {len(label_keys):,}")
    print(f"Malformed records: {malformed:,}")
    print(
        "Repeated events sharing the same feature key: "
        f"{total_events - len(label_keys):,}"
    )

    parquet = pq.ParquetFile(AUTH_FILE)

    matched_keys = set()
    matched_feature_rows = 0
    inspected_rows = 0
    batches = 0

    print("\nScanning authentication features...")

    for record_batch in parquet.iter_batches(
        batch_size=BATCH_SIZE,
        columns=[
            "window_start",
            "source_user",
            "source_computer",
        ],
    ):

        dataframe = record_batch.to_pandas()

        keys = pd.MultiIndex.from_arrays(
            [
                dataframe["window_start"].astype("int64"),
                dataframe["source_user"].astype(str),
                dataframe["source_computer"].astype(str),
            ]
        )

        mask = keys.isin(label_keys)

        matched_feature_rows += int(mask.sum())

        if mask.any():
            matched_keys.update(
                zip(
                    dataframe.loc[mask, "window_start"].astype(int),
                    dataframe.loc[mask, "source_user"].astype(str),
                    dataframe.loc[mask, "source_computer"].astype(str),
                )
            )

        inspected_rows += len(dataframe)
        batches += 1

        if batches % 100 == 0:
            print(f"Inspected {inspected_rows:,} feature rows")

    matched_events = sum(
        label_counts[key] for key in matched_keys
    )

    unmatched_keys = label_keys - matched_keys

    print("\n" + "=" * 65)
    print("ALIGNMENT RESULTS")
    print("=" * 65)

    print(f"Authentication rows inspected: {inspected_rows:,}")
    print(f"Unique Red-Team keys: {len(label_keys):,}")
    print(f"Matched unique keys: {len(matched_keys):,}")
    print(f"Unmatched unique keys: {len(unmatched_keys):,}")
    print(f"Matched Red-Team events: {matched_events:,}")
    print(
        "Unmatched Red-Team events: "
        f"{total_events - matched_events:,}"
    )
    print(f"Matching feature rows: {matched_feature_rows:,}")

    if total_events:
        print(
            "Event alignment percentage: "
            f"{matched_events / total_events * 100:.2f}%"
        )

    print("\nFirst 10 unmatched keys:")

    for key in sorted(unmatched_keys)[:10]:
        print(key)

    print("\n" + "=" * 65)

    if matched_keys:
        print("RESULT: RED-TEAM LABEL ALIGNMENT FOUND")
    else:
        print("RESULT: NO MATCHING RED-TEAM LABELS FOUND")

    print("=" * 65)


if __name__ == "__main__":
    verify_alignment()
