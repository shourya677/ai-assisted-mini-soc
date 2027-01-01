from pathlib import Path

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from backend.ml.model import AuthenticationAnomalyDetector
from backend.ml.evaluation import evaluate_model


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

PARQUET_FILE = Path(
    r"D:\SOC_ML_Data\processed_features\authentication_overlap.parquet"
)

REDTEAM_FILE = Path(
    r"C:\Users\Shourya\Documents\Downloads\redteam.txt.gz"
)

OUTPUT_DIR = Path(
    r"D:\SOC_ML_Data\experiment_results"
)

MODEL_FILE = OUTPUT_DIR / "isolation_forest.joblib"
PREDICTIONS_FILE = OUTPUT_DIR / "test_predictions.csv"

SPLIT_TIMESTAMP = 150600
WINDOW_SECONDS = 300

TRAIN_SAMPLE_LIMIT = 200_000
TEST_UNLABELLED_LIMIT = 50_000

BATCH_SIZE = 100_000
RANDOM_STATE = 42

FEATURE_COLUMNS = [
    "total_attempts",
    "failed_attempts",
    "successful_attempts",
    "failure_ratio",
    "unique_destination_users",
    "unique_destination_computers",
    "unique_authentication_types",
    "unique_logon_types",
]

METADATA_COLUMNS = [
    "window_start",
    "source_user",
    "source_computer",
]


# --------------------------------------------------
# LOAD RED-TEAM LABELS
# --------------------------------------------------

def load_positive_keys():
    import gzip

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
# EXTRACT CHRONOLOGICAL SAMPLES
# --------------------------------------------------

def extract_samples(positive_keys):
    parquet_file = pq.ParquetFile(PARQUET_FILE)

    train_parts = []
    test_parts = []

    train_seen = 0
    test_unlabelled_seen = 0

    train_total = 0
    test_total = 0

    train_positive = 0
    test_positive = 0

    train_stride = max(
        1,
        int(7_662_917 / TRAIN_SAMPLE_LIMIT)
    )

    test_stride = max(
        1,
        int(131_692_478 / TEST_UNLABELLED_LIMIT)
    )

    columns = METADATA_COLUMNS + FEATURE_COLUMNS

    print("\nReading Parquet data in batches...")

    for batch in parquet_file.iter_batches(
        batch_size=BATCH_SIZE,
        columns=columns
    ):
        dataframe = batch.to_pandas()

        timestamps = dataframe["window_start"].to_numpy()

        is_train = timestamps < SPLIT_TIMESTAMP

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

        train_mask = is_train & ~positive_mask
        test_mask = ~is_train

        train_total += int(is_train.sum())
        test_total += int(test_mask.sum())

        train_positive += int((is_train & positive_mask).sum())
        test_positive += int((test_mask & positive_mask).sum())

        # Systematic training sample.
        train_positions = np.flatnonzero(train_mask)

        if len(train_positions):
            global_positions = (
                train_seen + np.arange(len(train_positions))
            )

            selected = train_positions[
                global_positions % train_stride == 0
            ]

            if len(selected):
                train_parts.append(
                    dataframe.iloc[selected][FEATURE_COLUMNS].copy()
                )

        train_seen += int(train_mask.sum())

        # Systematic sample of unlabelled test rows.
        test_unlabelled_mask = test_mask & ~positive_mask
        test_positions = np.flatnonzero(test_unlabelled_mask)

        if len(test_positions):
            global_positions = (
                test_unlabelled_seen
                + np.arange(len(test_positions))
            )

            selected = test_positions[
                global_positions % test_stride == 0
            ]

            if len(selected):
                test_parts.append(
                    dataframe.iloc[selected].copy()
                )

        test_unlabelled_seen += int(
            test_unlabelled_mask.sum()
        )

        # Always retain every known positive test row.
        positive_positions = np.flatnonzero(
            test_mask & positive_mask
        )

        if len(positive_positions):
            test_parts.append(
                dataframe.iloc[positive_positions].copy()
            )

    if not train_parts:
        raise RuntimeError("No training samples were extracted.")

    if not test_parts:
        raise RuntimeError("No testing samples were extracted.")

    train_data = pd.concat(
        train_parts,
        ignore_index=True
    )

    test_data = pd.concat(
        test_parts,
        ignore_index=True
    )

    # Reconstruct test labels from Red-Team keys.
    test_labels = np.fromiter(
        (
            int(
                (timestamp, user, computer)
                in positive_keys
            )
            for timestamp, user, computer in zip(
                test_data["window_start"],
                test_data["source_user"],
                test_data["source_computer"],
            )
        ),
        dtype=int,
        count=len(test_data),
    )

    print("\nSample extraction completed.")
    print(f"Training rows scanned: {train_total:,}")
    print(f"Testing rows scanned: {test_total:,}")
    print(f"Training positive rows: {train_positive:,}")
    print(f"Testing positive rows: {test_positive:,}")

    return (
        train_data,
        test_data,
        test_labels,
    )


# --------------------------------------------------
# TRAIN AND EVALUATE
# --------------------------------------------------

def main():
    if not PARQUET_FILE.exists():
        raise FileNotFoundError(PARQUET_FILE)

    if not REDTEAM_FILE.exists():
        raise FileNotFoundError(REDTEAM_FILE)

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print("=" * 65)
    print("CHRONOLOGICAL ISOLATION FOREST EXPERIMENT")
    print("=" * 65)

    positive_keys = load_positive_keys()

    print(
        f"\nUnique Red-Team positive keys: "
        f"{len(positive_keys)}"
    )

    train_data, test_data, y_true = extract_samples(
        positive_keys
    )

    X_train = train_data[FEATURE_COLUMNS].astype(float)
    X_test = test_data[FEATURE_COLUMNS].astype(float)

    if not np.isfinite(X_train.to_numpy()).all():
        raise ValueError("Training features contain infinite values.")

    if not np.isfinite(X_test.to_numpy()).all():
        raise ValueError("Testing features contain infinite values.")

    print("\nTraining dataset:")
    print(f"Rows: {len(X_train):,}")

    print("\nTesting dataset:")
    print(f"Rows: {len(X_test):,}")
    print(f"Known positives: {int(y_true.sum()):,}")
    print(f"Unlabelled rows: {int((y_true == 0).sum()):,}")

    print("\nTraining Isolation Forest...")

    detector = AuthenticationAnomalyDetector(
        contamination=0.05,
        n_estimators=100,
        random_state=RANDOM_STATE,
    )

    detector.train(X_train)

    print("Training completed.")

    print("\nSaving trained model...")

    detector.save(str(MODEL_FILE))

    print(f"Model saved: {MODEL_FILE}")

    print("\nPredicting test samples...")

    predictions = detector.predict(X_test)

    y_pred = predictions["is_anomaly"].astype(int).to_numpy()

    print("Predictions completed.")

    print("\nCalculating evaluation metrics...")

    metrics = evaluate_model(
        y_true,
        y_pred
    )

    print("\n" + "=" * 65)
    print("EVALUATION RESULTS")
    print("=" * 65)

    for metric, value in metrics.items():
        print(f"{metric}: {value}")

    # Save predictions with identifiers and labels.
    output = test_data[
        METADATA_COLUMNS
    ].copy()

    output["actual_label"] = y_true
    output["predicted_label"] = y_pred
    output["anomaly_score"] = predictions[
        "anomaly_score"
    ].to_numpy()

    output.to_csv(
        PREDICTIONS_FILE,
        index=False
    )

    print("\n" + "=" * 65)
    print("EXPERIMENT COMPLETED")
    print("=" * 65)

    print(f"Training samples: {len(X_train):,}")
    print(f"Testing samples: {len(X_test):,}")
    print(f"Known positive test samples: {int(y_true.sum()):,}")
    print(f"Model file: {MODEL_FILE}")
    print(f"Predictions file: {PREDICTIONS_FILE}")


if __name__ == "__main__":
    main()
