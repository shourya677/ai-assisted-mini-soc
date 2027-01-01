from pathlib import Path

import pandas as pd

from backend.ml.dataset_loader import load_authentication_data
from backend.ml.preprocessing import preprocess_authentication_data
from backend.ml.feature_engineering import build_authentication_features


def iter_streaming_authentication_features(
    file_path: str,
    chunksize: int = 100_000,
    window_seconds: int = 300,
):
    """
    Generate authentication features from a large LANL dataset
    without loading the complete dataset into memory.

    Assumes records are chronologically ordered by numeric timestamp.

    Incomplete final windows are retained between chunks so that
    records belonging to the same window are aggregated together.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    if not path.is_file():
        raise ValueError(f"Expected a dataset file: {path}")

    if chunksize <= 0:
        raise ValueError("chunksize must be greater than zero")

    if window_seconds <= 0:
        raise ValueError("window_seconds must be greater than zero")

    pending_records = pd.DataFrame()
    previous_timestamp = None

    chunks = load_authentication_data(
        str(path),
        chunksize=chunksize,
    )

    for chunk_number, raw_chunk in enumerate(chunks, start=1):

        # Validate timestamps numerically, not lexicographically.
        numeric_times = pd.to_numeric(
            raw_chunk["time"],
            errors="coerce",
        )

        valid_times = numeric_times.dropna()

        if not valid_times.is_monotonic_increasing:
            raise ValueError(
                f"Dataset is not chronologically sorted "
                f"inside chunk {chunk_number}"
            )

        if not valid_times.empty:

            first_timestamp = float(valid_times.iloc[0])
            last_timestamp = float(valid_times.iloc[-1])

            if (
                previous_timestamp is not None
                and first_timestamp < previous_timestamp
            ):
                raise ValueError(
                    f"Dataset timestamp ordering moved backwards "
                    f"at chunk {chunk_number}"
                )

            previous_timestamp = last_timestamp

        # Clean the current chunk.
        cleaned_chunk = preprocess_authentication_data(raw_chunk)

        if cleaned_chunk.empty:
            continue

        # Combine the unfinished window from the previous chunk.
        if not pending_records.empty:
            cleaned_chunk = pd.concat(
                [pending_records, cleaned_chunk],
                ignore_index=True,
            )

        # Calculate five-minute window identifiers.
        cleaned_chunk = cleaned_chunk.copy()

        cleaned_chunk["window_start"] = (
            cleaned_chunk["time"] // window_seconds
        ) * window_seconds

        latest_window = cleaned_chunk["window_start"].max()

        # Complete windows can now be safely aggregated.
        completed_records = cleaned_chunk[
            cleaned_chunk["window_start"] < latest_window
        ].drop(columns=["window_start"])

        # Retain the latest incomplete window for the next chunk.
        pending_records = cleaned_chunk[
            cleaned_chunk["window_start"] == latest_window
        ].drop(columns=["window_start"])

        if not completed_records.empty:

            features = build_authentication_features(
                completed_records,
                window_seconds=window_seconds,
            )

            if not features.empty:
                yield features

    # Process the final pending window after reaching end of file.
    if not pending_records.empty:

        final_features = build_authentication_features(
            pending_records,
            window_seconds=window_seconds,
        )

        if not final_features.empty:
            yield final_features


if __name__ == "__main__":
    print("LANL streaming feature-engineering module is ready.")
