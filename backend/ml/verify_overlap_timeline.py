from pathlib import Path
import pyarrow.parquet as pq

PARQUET_FILE = Path(
    r"D:\SOC_ML_Data\processed_features\authentication_overlap.parquet"
)

BATCH_SIZE = 100_000


def verify_timeline():
    if not PARQUET_FILE.is_file():
        raise FileNotFoundError(PARQUET_FILE)

    parquet = pq.ParquetFile(PARQUET_FILE)

    minimum = None
    maximum = None
    total_rows = 0
    batches = 0

    print("=" * 60)
    print("AUTHENTICATION TIMELINE VERIFICATION")
    print("=" * 60)

    for batch in parquet.iter_batches(
        batch_size=BATCH_SIZE,
        columns=["window_start"],
    ):
        values = batch.column(0).to_numpy()

        if len(values) == 0:
            continue

        batch_min = int(values.min())
        batch_max = int(values.max())

        minimum = (
            batch_min if minimum is None
            else min(minimum, batch_min)
        )

        maximum = (
            batch_max if maximum is None
            else max(maximum, batch_max)
        )

        total_rows += len(values)
        batches += 1

        if batches % 100 == 0:
            print(f"Inspected {total_rows:,} rows")

    target_timestamp = 2_557_047
    target_window = (target_timestamp // 300) * 300

    print("\n" + "=" * 60)
    print("VERIFICATION RESULTS")
    print("=" * 60)
    print(f"Rows checked: {total_rows:,}")
    print(f"Minimum window: {minimum}")
    print(f"Maximum window: {maximum}")
    print(f"Batches inspected: {batches}")
    print(f"Red-Team maximum timestamp: {target_timestamp}")
    print(f"Red-Team target window: {target_window}")

    if maximum is not None and maximum >= target_window:
        print("Timeline coverage: CONFIRMED")
    else:
        print("Timeline coverage: NOT CONFIRMED")

    print("=" * 60)


if __name__ == "__main__":
    verify_timeline()
