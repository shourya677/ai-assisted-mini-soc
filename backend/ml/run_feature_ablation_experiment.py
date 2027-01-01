from pathlib import Path
import gzip

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from backend.ml.model import AuthenticationAnomalyDetector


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
    r"D:\SOC_ML_Data\feature_ablation_results"
)

MODEL_FILE = OUTPUT_DIR / "selected_feature_ablation_model.joblib"

VALIDATION_METRICS_FILE = (
    OUTPUT_DIR / "validation_comparison.csv"
)

VALIDATION_PREDICTIONS_FILE = (
    OUTPUT_DIR / "validation_predictions.csv"
)

TEST_PREDICTIONS_FILE = (
    OUTPUT_DIR / "selected_model_test_predictions.csv"
)

TEST_METRICS_FILE = (
    OUTPUT_DIR / "selected_model_test_metrics.csv"
)

SPLIT_TIMESTAMP = 150600
TEST_START_TIMESTAMP = 1072200

WINDOW_SECONDS = 300
BATCH_SIZE = 100_000

TRAIN_SAMPLE_LIMIT = 200_000
VALIDATION_UNLABELLED_LIMIT = 50_000
TEST_UNLABELLED_LIMIT = 50_000

RANDOM_STATE = 42

CONTAMINATION = 0.05
N_ESTIMATORS = 100


# --------------------------------------------------
# FEATURE CONFIGURATIONS
# --------------------------------------------------

FEATURE_CONFIGURATIONS = {
    "A_Baseline": [
        "total_attempts",
        "failed_attempts",
        "successful_attempts",
        "failure_ratio",
        "unique_destination_users",
        "unique_destination_computers",
        "unique_authentication_types",
        "unique_logon_types",
    ],

    "B_Authentication_Diversity": [
        "unique_authentication_types",
        "unique_destination_computers",
    ],

    "C_Behavioural": [
        "failure_ratio",
        "failed_attempts",
        "unique_destination_computers",
        "unique_authentication_types",
    ],

    "D_Reduced_Volume": [
        "failed_attempts",
        "failure_ratio",
        "unique_destination_users",
        "unique_destination_computers",
        "unique_authentication_types",
        "unique_logon_types",
    ],
}

METADATA_COLUMNS = [
    "window_start",
    "source_user",
    "source_computer",
]

ALL_FEATURE_COLUMNS = list(
    FEATURE_CONFIGURATIONS["A_Baseline"]
)

PARQUET_COLUMNS = (
    METADATA_COLUMNS + ALL_FEATURE_COLUMNS
)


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
# EXTRACT THREE-WAY CHRONOLOGICAL SAMPLES
# --------------------------------------------------

def extract_samples(positive_keys):

    parquet_file = pq.ParquetFile(PARQUET_FILE)

    train_parts = []
    validation_parts = []
    test_parts = []

    train_seen = 0
    validation_unlabelled_seen = 0
    test_unlabelled_seen = 0

    counts = {
        "training": {"total": 0, "positive": 0},
        "validation": {"total": 0, "positive": 0},
        "testing": {"total": 0, "positive": 0},
    }

    # Preserve the earlier systematic sampling approach.
    train_stride = max(
        1,
        int(7_662_917 / TRAIN_SAMPLE_LIMIT)
    )

    validation_stride = max(
        1,
        int(49_254_098 / VALIDATION_UNLABELLED_LIMIT)
    )

    test_stride = max(
        1,
        int(82_438_380 / TEST_UNLABELLED_LIMIT)
    )

    print("\nSampling configuration:")
    print(f"Training stride: {train_stride}")
    print(f"Validation stride: {validation_stride}")
    print(f"Testing stride: {test_stride}")

    print("\nReading Parquet data in batches...")

    total_scanned = 0
    batch_number = 0

    for batch in parquet_file.iter_batches(
        batch_size=BATCH_SIZE,
        columns=PARQUET_COLUMNS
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

        # ------------------------------------------
        # TRAINING SAMPLE
        # ------------------------------------------

        train_unlabelled_mask = (
            training_mask & ~positive_mask
        )

        train_positions = np.flatnonzero(
            train_unlabelled_mask
        )

        if len(train_positions):

            global_positions = (
                train_seen + np.arange(len(train_positions))
            )

            selected = train_positions[
                global_positions % train_stride == 0
            ]

            if len(selected):

                train_parts.append(
                    dataframe.iloc[selected][
                        ALL_FEATURE_COLUMNS
                    ].copy()
                )

        train_seen += int(
            train_unlabelled_mask.sum()
        )

        # ------------------------------------------
        # VALIDATION SAMPLE
        # ------------------------------------------

        validation_unlabelled_mask = (
            validation_mask & ~positive_mask
        )

        validation_positions = np.flatnonzero(
            validation_unlabelled_mask
        )

        if len(validation_positions):

            global_positions = (
                validation_unlabelled_seen
                + np.arange(len(validation_positions))
            )

            selected = validation_positions[
                global_positions % validation_stride == 0
            ]

            if len(selected):

                validation_parts.append(
                    dataframe.iloc[selected][
                        METADATA_COLUMNS + ALL_FEATURE_COLUMNS
                    ].copy()
                )

        validation_unlabelled_seen += int(
            validation_unlabelled_mask.sum()
        )

        # Retain every known positive validation row.
        validation_positive_positions = np.flatnonzero(
            validation_mask & positive_mask
        )

        if len(validation_positive_positions):

            validation_parts.append(
                dataframe.iloc[validation_positive_positions][
                    METADATA_COLUMNS + ALL_FEATURE_COLUMNS
                ].copy()
            )

        # ------------------------------------------
        # TEST SAMPLE
        # ------------------------------------------

        test_unlabelled_mask = (
            testing_mask & ~positive_mask
        )

        test_positions = np.flatnonzero(
            test_unlabelled_mask
        )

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
                    dataframe.iloc[selected][
                        METADATA_COLUMNS + ALL_FEATURE_COLUMNS
                    ].copy()
                )

        test_unlabelled_seen += int(
            test_unlabelled_mask.sum()
        )

        # Retain every known positive test row.
        test_positive_positions = np.flatnonzero(
            testing_mask & positive_mask
        )

        if len(test_positive_positions):

            test_parts.append(
                dataframe.iloc[test_positive_positions][
                    METADATA_COLUMNS + ALL_FEATURE_COLUMNS
                ].copy()
            )

        total_scanned += len(dataframe)
        batch_number += 1

        if batch_number % 100 == 0:

            print(
                f"Scanned {total_scanned:,} feature rows..."
            )

    # ------------------------------------------
    # COMBINE SAMPLES
    # ------------------------------------------

    if not train_parts:
        raise RuntimeError("No training samples extracted.")

    if not validation_parts:
        raise RuntimeError("No validation samples extracted.")

    if not test_parts:
        raise RuntimeError("No test samples extracted.")

    train_data = pd.concat(
        train_parts,
        ignore_index=True
    )

    validation_data = pd.concat(
        validation_parts,
        ignore_index=True
    )

    test_data = pd.concat(
        test_parts,
        ignore_index=True
    )

    # ------------------------------------------
    # RECONSTRUCT LABELS
    # ------------------------------------------

    def create_labels(data):

        return np.fromiter(
            (
                int(
                    (timestamp, user, computer)
                    in positive_keys
                )
                for timestamp, user, computer in zip(
                    data["window_start"],
                    data["source_user"],
                    data["source_computer"],
                )
            ),
            dtype=int,
            count=len(data),
        )

    y_validation = create_labels(validation_data)
    y_test = create_labels(test_data)

    # ------------------------------------------
    # VERIFY EXTRACTION
    # ------------------------------------------

    print("\n" + "=" * 65)
    print("SAMPLE EXTRACTION SUMMARY")
    print("=" * 65)

    print(f"Training rows scanned: {counts['training']['total']:,}")
    print(f"Validation rows scanned: {counts['validation']['total']:,}")
    print(f"Testing rows scanned: {counts['testing']['total']:,}")

    print(f"\nTraining samples: {len(train_data):,}")

    print(f"\nValidation samples: {len(validation_data):,}")
    print(f"Validation positives: {int(y_validation.sum()):,}")
    print(
        f"Validation unlabelled: "
        f"{int((y_validation == 0).sum()):,}"
    )

    print(f"\nTesting samples: {len(test_data):,}")
    print(f"Testing positives: {int(y_test.sum()):,}")
    print(
        f"Testing unlabelled: "
        f"{int((y_test == 0).sum()):,}"
    )

    if counts["training"]["positive"] != 0:
        raise RuntimeError(
            "Training period unexpectedly contains positive labels."
        )

    if counts["validation"]["positive"] != 233:
        raise RuntimeError(
            "Validation positive count differs from the inspected 233."
        )

    if counts["testing"]["positive"] != 239:
        raise RuntimeError(
            "Testing positive count differs from the inspected 239."
        )

    if int(y_validation.sum()) != 233:
        raise RuntimeError("Validation sample lost positive labels.")

    if int(y_test.sum()) != 239:
        raise RuntimeError("Test sample lost positive labels.")

    if len(train_data) == 0:
        raise RuntimeError("Training sample is empty.")

    return (
        train_data,
        validation_data,
        y_validation,
        test_data,
        y_test,
    )


# --------------------------------------------------
# FEATURE AND SCORE VALIDATION
# --------------------------------------------------

def validate_features(data, feature_columns, dataset_name):

    values = data[feature_columns].to_numpy(dtype=float)

    if not np.isfinite(values).all():

        raise ValueError(
            f"{dataset_name} contains missing or infinite feature values."
        )


# --------------------------------------------------
# EVALUATION METRICS
# --------------------------------------------------

def calculate_metrics(y_true, predictions):

    y_pred = (
        predictions["is_anomaly"]
        .astype(int)
        .to_numpy()
    )

    anomaly_scores = (
        predictions["anomaly_score"]
        .astype(float)
        .to_numpy()
    )

    matrix = confusion_matrix(
        y_true,
        y_pred,
        labels=[0, 1]
    )

    tn, fp, fn, tp = matrix.ravel()

    return {
        "roc_auc": roc_auc_score(
            y_true,
            anomaly_scores
        ),

        "average_precision": average_precision_score(
            y_true,
            anomaly_scores
        ),

        "precision": precision_score(
            y_true,
            y_pred,
            zero_division=0
        ),

        "recall": recall_score(
            y_true,
            y_pred,
            zero_division=0
        ),

        "f1": f1_score(
            y_true,
            y_pred,
            zero_division=0
        ),

        "true_positive": int(tp),
        "false_positive": int(fp),
        "false_negative": int(fn),
        "true_negative": int(tn),
    }


# --------------------------------------------------
# RUN FEATURE ABLATION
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
    print("THREE-WAY CHRONOLOGICAL FEATURE ABLATION")
    print("=" * 65)

    positive_keys = load_positive_keys()

    print(
        f"\nUnique Red-Team positive keys: "
        f"{len(positive_keys):,}"
    )

    if len(positive_keys) != 472:
        raise RuntimeError(
            "Expected 472 unique Red-Team positive keys."
        )

    (
        train_data,
        validation_data,
        y_validation,
        test_data,
        y_test,
    ) = extract_samples(positive_keys)

    # Validate shared datasets once.
    validate_features(
        train_data,
        ALL_FEATURE_COLUMNS,
        "Training data"
    )

    validate_features(
        validation_data,
        ALL_FEATURE_COLUMNS,
        "Validation data"
    )

    # The test dataset is extracted and checked for labels,
    # but its model predictions are deferred until selection.
    validate_features(
        test_data,
        ALL_FEATURE_COLUMNS,
        "Test data"
    )

    X_train_all = train_data[ALL_FEATURE_COLUMNS].astype(float)

    X_validation_all = validation_data[
        ALL_FEATURE_COLUMNS
    ].astype(float)

    validation_results = []
    validation_prediction_parts = []

    best_configuration = None
    best_detector = None
    best_average_precision = -1.0
    best_roc_auc = -1.0

    # ------------------------------------------
    # TRAIN AND COMPARE FOUR CONFIGURATIONS
    # ------------------------------------------

    for configuration_name, feature_columns in (
        FEATURE_CONFIGURATIONS.items()
    ):

        print("\n" + "=" * 65)
        print(f"CONFIGURATION: {configuration_name}")
        print("=" * 65)

        print(f"Number of features: {len(feature_columns)}")

        print("Features:")

        for feature in feature_columns:
            print(f"  - {feature}")

        X_train = X_train_all[feature_columns]
        X_validation = X_validation_all[feature_columns]

        print("\nTraining Isolation Forest...")

        detector = AuthenticationAnomalyDetector(
            contamination=CONTAMINATION,
            n_estimators=N_ESTIMATORS,
            random_state=RANDOM_STATE,
        )

        detector.train(X_train)

        print("Training completed.")

        print("Predicting validation sample...")

        predictions = detector.predict(X_validation)

        metrics = calculate_metrics(
            y_validation,
            predictions
        )

        result = {
            "configuration": configuration_name,
            "feature_count": len(feature_columns),
            "features": ";".join(feature_columns),
            "training_samples": len(X_train),
            "validation_samples": len(X_validation),
            "validation_positives": int(y_validation.sum()),
            **metrics,
        }

        validation_results.append(result)

        print("\nValidation results:")

        for metric, value in metrics.items():
            print(f"{metric}: {value}")

        # Save validation predictions for reproducibility.
        validation_output = validation_data[
            METADATA_COLUMNS
        ].copy()

        validation_output["configuration"] = (
            configuration_name
        )

        validation_output["actual_label"] = y_validation

        validation_output["predicted_label"] = (
            predictions["is_anomaly"].astype(int).to_numpy()
        )

        validation_output["anomaly_score"] = (
            predictions["anomaly_score"].to_numpy()
        )

        validation_prediction_parts.append(
            validation_output
        )

        # Select using validation AP first, ROC-AUC as tie-breaker.
        current_ap = metrics["average_precision"]
        current_auc = metrics["roc_auc"]

        if (
            current_ap > best_average_precision
            or (
                current_ap == best_average_precision
                and current_auc > best_roc_auc
            )
        ):

            best_average_precision = current_ap
            best_roc_auc = current_auc

            best_configuration = configuration_name
            best_detector = detector

            print("\nCurrent best validation configuration.")

        else:

            del detector

    # ------------------------------------------
    # SAVE VALIDATION COMPARISON
    # ------------------------------------------

    comparison = pd.DataFrame(validation_results)

    comparison = comparison.sort_values(
        by=["average_precision", "roc_auc"],
        ascending=False
    )

    comparison.to_csv(
        VALIDATION_METRICS_FILE,
        index=False
    )

    all_validation_predictions = pd.concat(
        validation_prediction_parts,
        ignore_index=True
    )

    all_validation_predictions.to_csv(
        VALIDATION_PREDICTIONS_FILE,
        index=False
    )

    print("\n" + "=" * 65)
    print("VALIDATION CONFIGURATION COMPARISON")
    print("=" * 65)

    print(
        comparison[
            [
                "configuration",
                "roc_auc",
                "average_precision",
                "precision",
                "recall",
                "f1",
            ]
        ].to_string(index=False)
    )

    print(f"\nSelected configuration: {best_configuration}")

    print(
        f"Best validation Average Precision: "
        f"{best_average_precision:.6f}"
    )

    print(
        f"Validation comparison saved: "
        f"{VALIDATION_METRICS_FILE}"
    )

    # ------------------------------------------
    # SAVE SELECTED MODEL
    # ------------------------------------------

    if best_detector is None:
        raise RuntimeError("No best model was selected.")

    print("\nSaving selected model...")

    best_detector.save(str(MODEL_FILE))

    print(f"Model saved: {MODEL_FILE}")

    # ------------------------------------------
    # FINAL TEST EVALUATION
    # ------------------------------------------

    print("\n" + "=" * 65)
    print("FINAL HELD-OUT TEST EVALUATION")
    print("=" * 65)

    selected_features = FEATURE_CONFIGURATIONS[
        best_configuration
    ]

    X_test = test_data[selected_features].astype(float)

    print(f"Selected configuration: {best_configuration}")
    print(f"Test samples: {len(X_test):,}")
    print(f"Known positives: {int(y_test.sum()):,}")

    print("\nPredicting held-out test sample...")

    test_predictions = best_detector.predict(X_test)

    test_metrics = calculate_metrics(
        y_test,
        test_predictions
    )

    print("\nFinal test results:")

    for metric, value in test_metrics.items():
        print(f"{metric}: {value}")

    # Save test predictions.
    test_output = test_data[
        METADATA_COLUMNS
    ].copy()

    test_output["actual_label"] = y_test

    test_output["predicted_label"] = (
        test_predictions["is_anomaly"].astype(int).to_numpy()
    )

    test_output["anomaly_score"] = (
        test_predictions["anomaly_score"].to_numpy()
    )

    test_output["selected_configuration"] = (
        best_configuration
    )

    test_output.to_csv(
        TEST_PREDICTIONS_FILE,
        index=False
    )

    # Save final test metrics.
    test_metrics_output = pd.DataFrame([
        {
            "selected_configuration": best_configuration,
            "feature_count": len(selected_features),
            "features": ";".join(selected_features),
            "training_samples": len(X_train_all),
            "test_samples": len(X_test),
            "test_positives": int(y_test.sum()),
            **test_metrics,
        }
    ])

    test_metrics_output.to_csv(
        TEST_METRICS_FILE,
        index=False
    )

    # ------------------------------------------
    # FINAL SUMMARY
    # ------------------------------------------

    print("\n" + "=" * 65)
    print("FEATURE ABLATION EXPERIMENT COMPLETED")
    print("=" * 65)

    print(f"Selected configuration: {best_configuration}")
    print(f"Training samples: {len(X_train_all):,}")
    print(f"Validation samples: {len(validation_data):,}")
    print(f"Testing samples: {len(test_data):,}")

    print("\nOutput files:")

    print(f"Validation comparison: {VALIDATION_METRICS_FILE}")
    print(f"Validation predictions: {VALIDATION_PREDICTIONS_FILE}")
    print(f"Selected model: {MODEL_FILE}")
    print(f"Test predictions: {TEST_PREDICTIONS_FILE}")
    print(f"Test metrics: {TEST_METRICS_FILE}")


if __name__ == "__main__":
    main()
