
from pathlib import Path
from time import perf_counter

import pyarrow as pa
import pyarrow.parquet as pq

from backend.ml.streaming_feature_engineering import (
    iter_streaming_authentication_features,
)


# ============================================================
# CONFIGURATION
# ============================================================

AUTH_FILE = Path(r"D:\auth.txt\auth.txt")

OUTPUT_FILE = Path(
    r"D:\SOC_ML_Data\processed_features\pilot_250_batches.parquet"
)

CHUNKSIZE = 100_000
MAX_BATCHES = 250
WINDOW_SECONDS = 300
COMPRESSION = "snappy"


# ============================================================
# EXPORT FUNCTION
# ============================================================

def export_feature_batches(
    input_file: Path,
    output_file: Path,
    chunksize: int = 100_000,
    max_batches: int | None = None,
    window_seconds: int = 300,
    compression: str = "snappy",
) -> dict:

    start_time = perf_counter()

    input_file = Path(input_file)
    output_file = Path(output_file)

    partial_file = output_file.with_name(
        output_file.name + ".partial"
    )

    # --------------------------------------------------------
    # Validate configuration
    # --------------------------------------------------------

    if not input_file.exists():
        raise FileNotFoundError(
            f"Input dataset not found: {input_file}"
        )

    if not input_file.is_file():
        raise ValueError(
            f"Expected an input dataset file: {input_file}"
        )

    if chunksize <= 0:
        raise ValueError("chunksize must be greater than zero")

    if max_batches is not None and max_batches <= 0:
        raise ValueError("max_batches must be greater than zero")

    if window_seconds <= 0:
        raise ValueError(
            "window_seconds must be greater than zero"
        )

    if output_file.exists():
        raise FileExistsError(
            f"Output already exists. Refusing to overwrite: {output_file}"
        )

    if partial_file.exists():
        raise FileExistsError(
            f"Partial output already exists. "
            f"Inspect or remove it before retrying: {partial_file}"
        )

    output_file.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    # --------------------------------------------------------
    # Initialize export tracking
    # --------------------------------------------------------

    writer = None
    batches_written = 0
    total_rows = 0

    print("=" * 65)
    print("LANL AUTHENTICATION FEATURE EXPORT")
    print("=" * 65)

    print(f"Input file:       {input_file}")
    print(f"Output file:      {output_file}")
    print(f"Chunk size:       {chunksize:,}")
    print(f"Maximum batches:  {max_batches}")
    print(f"Window seconds:   {window_seconds}")
    print(f"Compression:      {compression}")
    print("=" * 65)

    try:

        # ----------------------------------------------------
        # Stream feature batches
        # ----------------------------------------------------

        feature_batches = iter_streaming_authentication_features(
            file_path=str(input_file),
            chunksize=chunksize,
            window_seconds=window_seconds,
        )

        for batch_number, features in enumerate(
            feature_batches,
            start=1,
        ):

            if (
                max_batches is not None
                and batch_number > max_batches
            ):
                break

            if features.empty:
                continue

            # Convert Pandas DataFrame to Arrow Table
            table = pa.Table.from_pandas(
                features,
                preserve_index=False,
            )

            # Create Parquet writer using first batch schema
            if writer is None:
                writer = pq.ParquetWriter(
                    where=str(partial_file),
                    schema=table.schema,
                    compression=compression,
                )

            # Ensure every batch has the same schema
            if not table.schema.equals(
                writer.schema,
                check_metadata=False,
            ):
                raise ValueError(
                    f"Schema mismatch in batch {batch_number}"
                )

            # Write one batch as one row group
            writer.write_table(table)

            batches_written += 1
            total_rows += len(features)

            if batches_written % 10 == 0:
                print(
                    f"Progress: {batches_written} batches | "
                    f"{total_rows:,} feature rows"
                )

        # ----------------------------------------------------
        # Close writer
        # ----------------------------------------------------

        if writer is not None:
            writer.close()
            writer = None

        if batches_written == 0:
            raise RuntimeError(
                "No feature batches were generated. "
                "Parquet output was not created."
            )

        # ----------------------------------------------------
        # Finalize output
        # ----------------------------------------------------

        partial_file.replace(output_file)

        processing_time = perf_counter() - start_time

        file_size_mb = output_file.stat().st_size / (
            1024 * 1024
        )

        result = {
            "status": "SUCCESS",
            "output_file": str(output_file),
            "batches_written": batches_written,
            "total_rows": total_rows,
            "file_size_mb": round(file_size_mb, 2),
            "processing_time_seconds": round(
                processing_time,
                2,
            ),
        }

        print("\n" + "=" * 65)
        print("250-BATCH PILOT EXPORT COMPLETED")
        print("=" * 65)

        for key, value in result.items():
            print(f"{key}: {value}")

        print("=" * 65)

        return result

    except Exception:

        # ----------------------------------------------------
        # Cleanup after an error
        # ----------------------------------------------------

        if writer is not None:
            writer.close()

        if partial_file.exists():
            partial_file.unlink()

        raise


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":

    result = export_feature_batches(
        input_file=AUTH_FILE,
        output_file=OUTPUT_FILE,
        chunksize=CHUNKSIZE,
        max_batches=MAX_BATCHES,
        window_seconds=WINDOW_SECONDS,
        compression=COMPRESSION,
    )
