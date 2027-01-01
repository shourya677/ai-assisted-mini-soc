from pathlib import Path
import time

import pyarrow as pa
import pyarrow.parquet as pq

from backend.ml.streaming_feature_engineering import (
    iter_streaming_authentication_features,
)


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

AUTH_FILE = Path(r"D:\auth.txt\auth.txt")

OUTPUT_FILE = Path(
    r"D:\SOC_ML_Data\processed_features\authentication_overlap.parquet"
)

CHUNKSIZE = 100_000
WINDOW_SECONDS = 300

# Maximum timestamp found in the LANL Red-Team dataset
REDTEAM_MAX_TIMESTAMP = 2_557_047

# Include the complete five-minute window containing
# the final Red-Team timestamp.
TARGET_WINDOW = (
    REDTEAM_MAX_TIMESTAMP // WINDOW_SECONDS
) * WINDOW_SECONDS

COMPRESSION = "snappy"


def export_overlap_features():

    print("=" * 65)
    print("LANL AUTHENTICATION OVERLAP EXPORT")
    print("=" * 65)

    print(f"Authentication file: {AUTH_FILE}")
    print(f"Output file: {OUTPUT_FILE}")
    print(f"Chunk size: {CHUNKSIZE:,}")
    print(f"Red-Team maximum timestamp: {REDTEAM_MAX_TIMESTAMP:,}")
    print(f"Target feature window: {TARGET_WINDOW:,}")
    print(f"Window duration: {WINDOW_SECONDS} seconds")
    print("=" * 65)

    if not AUTH_FILE.exists():
        raise FileNotFoundError(
            f"Authentication dataset not found: {AUTH_FILE}"
        )

    if not AUTH_FILE.is_file():
        raise ValueError("Authentication path must be a file.")

    if OUTPUT_FILE.exists():
        raise FileExistsError(
            f"Output already exists: {OUTPUT_FILE}\n"
            "Rename or preserve the existing file before retrying."
        )

    partial_file = OUTPUT_FILE.with_suffix(".parquet.partial")

    if partial_file.exists():
        raise FileExistsError(
            f"Partial output already exists: {partial_file}\n"
            "Inspect and preserve it before retrying."
        )

    OUTPUT_FILE.parent.mkdir(parents=True, exist_ok=True)

    writer = None
    batches_written = 0
    total_rows = 0
    reached_target = False

    start_time = time.perf_counter()

    try:

        feature_batches = iter_streaming_authentication_features(
            file_path=str(AUTH_FILE),
            chunksize=CHUNKSIZE,
            window_seconds=WINDOW_SECONDS,
        )

        for features in feature_batches:

            if features.empty:
                continue

            table = pa.Table.from_pandas(
                features,
                preserve_index=False,
            )

            if writer is None:
                writer = pq.ParquetWriter(
                    str(partial_file),
                    table.schema,
                    compression=COMPRESSION,
                )

            writer.write_table(table)

            batches_written += 1
            total_rows += len(features)

            maximum_window = int(
                features["window_start"].max()
            )

            if batches_written % 10 == 0:
                elapsed = time.perf_counter() - start_time

                print(
                    f"Feature batches: {batches_written:,} | "
                    f"Rows: {total_rows:,} | "
                    f"Latest window: {maximum_window:,} | "
                    f"Time: {elapsed:.1f} sec"
                )

            if maximum_window >= TARGET_WINDOW:
                reached_target = True
                print("\nTarget Red-Team timeline reached.")
                break

        if writer is not None:
            writer.close()
            writer = None

        if not reached_target:
            raise RuntimeError(
                "Authentication dataset ended before reaching "
                f"target window {TARGET_WINDOW:,}."
            )

        if not partial_file.exists():
            raise RuntimeError("No Parquet output was generated.")

        # Verify the partial Parquet file before finalizing.
        verification = pq.ParquetFile(str(partial_file))

        verified_rows = verification.metadata.num_rows

        if verified_rows != total_rows:
            raise RuntimeError(
                "Parquet row verification failed."
            )

        if verified_rows == 0:
            raise RuntimeError("Export contains no feature rows.")

        # Preserve the verified output under its final name.
        partial_file.replace(OUTPUT_FILE)

        elapsed = time.perf_counter() - start_time
        size_mb = OUTPUT_FILE.stat().st_size / (1024 ** 2)

        print("\n" + "=" * 65)
        print("OVERLAP EXPORT COMPLETED")
        print("=" * 65)
        print("Status: SUCCESS")
        print(f"Output: {OUTPUT_FILE}")
        print(f"Feature batches written: {batches_written:,}")
        print(f"Total feature rows: {total_rows:,}")
        print(f"Verified rows: {verified_rows:,}")
        print(
            f"Maximum exported window: {maximum_window:,}"
        )
        print(f"Target window: {TARGET_WINDOW:,}")
        print(f"File size: {size_mb:.2f} MB")
        print(f"Processing time: {elapsed:.2f} seconds")
        print("=" * 65)

    except Exception:

        if writer is not None:
            writer.close()

        print("\nExport failed.")
        print(
            "Any partial output has been preserved at: "
            f"{partial_file}"
        )
        raise


if __name__ == "__main__":
    export_overlap_features()
