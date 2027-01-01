from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.metrics import (
    average_precision_score,
    roc_auc_score,
)

from backend.ml.model import AuthenticationAnomalyDetector
from backend.ml import run_feature_ablation_experiment as experiment


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

OUTPUT_DIR = Path(
    r"D:\SOC_ML_Data\paired_comparison_results"
)

PREDICTIONS_FILE = (
    OUTPUT_DIR / "paired_test_predictions.csv"
)

RANKING_FILE = (
    OUTPUT_DIR / "paired_ranking_comparison.csv"
)

METRICS_FILE = (
    OUTPUT_DIR / "paired_overall_metrics.csv"
)

REVIEW_CAPACITIES = [0.01, 0.02, 0.05, 0.10]

MODEL_CONFIGURATIONS = {
    "A_Baseline": experiment.FEATURE_CONFIGURATIONS[
        "A_Baseline"
    ],
    "C_Behavioural": experiment.FEATURE_CONFIGURATIONS[
        "C_Behavioural"
    ],
}


# --------------------------------------------------
# RANKING METRICS
# --------------------------------------------------

def calculate_ranking_metrics(
    predictions,
    model_name,
    y_true,
):
    total = len(predictions)
    total_positives = int(np.sum(y_true))

    prevalence = total_positives / total

    ranked = predictions.sort_values(
        "anomaly_score",
        ascending=False,
        kind="mergesort",
    ).reset_index(drop=True)

    results = []

    for capacity in REVIEW_CAPACITIES:

        review_count = max(
            1,
            int(total * capacity),
        )

        reviewed = ranked.head(review_count)

        positives_found = int(
            reviewed["actual_label"].sum()
        )

        unlabelled_count = (
            review_count - positives_found
        )

        precision = (
            positives_found / review_count
        )

        recall = (
            positives_found / total_positives
            if total_positives
            else 0.0
        )

        lift = (
            precision / prevalence
            if prevalence
            else 0.0
        )

        results.append({
            "model": model_name,
            "review_capacity": f"{capacity:.0%}",
            "total_test_observations": total,
            "known_positive_observations": total_positives,
            "observations_reviewed": review_count,
            "known_positives_found": positives_found,
            "unlabelled_observations": unlabelled_count,
            "precision": precision,
            "recall": recall,
            "positive_prevalence": prevalence,
            "lift": lift,
        })

    return results


# --------------------------------------------------
# MAIN EXPERIMENT
# --------------------------------------------------

def main():

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    print("=" * 70)
    print("PAIRED BASELINE VS BEHAVIOURAL RANKING EXPERIMENT")
    print("=" * 70)

    # ----------------------------------------------
    # LOAD POSITIVE LABELS AND SHARED SAMPLES
    # ----------------------------------------------

    print("\nLoading Red-Team positive labels...")

    positive_keys = experiment.load_positive_keys()

    if len(positive_keys) != 472:
        raise RuntimeError(
            f"Expected 472 positive keys, found {len(positive_keys)}."
        )

    print(f"Unique positive keys: {len(positive_keys):,}")

    print("\nExtracting shared chronological samples...")

    (
        train_data,
        validation_data,
        y_validation,
        test_data,
        y_test,
    ) = experiment.extract_samples(positive_keys)

    print("\nShared sample extraction completed.")

    # ----------------------------------------------
    # VALIDATE SHARED DATA
    # ----------------------------------------------

    experiment.validate_features(
        train_data,
        experiment.ALL_FEATURE_COLUMNS,
        "Training data",
    )

    experiment.validate_features(
        test_data,
        experiment.ALL_FEATURE_COLUMNS,
        "Test data",
    )

    if len(test_data) != len(y_test):
        raise RuntimeError(
            "Test feature and label counts do not match."
        )

    if int(np.sum(y_test)) != 239:
        raise RuntimeError(
            "Expected exactly 239 known test positives."
        )

    if train_data.empty or test_data.empty:
        raise RuntimeError(
            "Training or test dataset is empty."
        )

    print("\n" + "=" * 70)
    print("PAIRED DATASET SUMMARY")
    print("=" * 70)

    print(f"Training observations: {len(train_data):,}")
    print(f"Test observations: {len(test_data):,}")
    print(f"Known test positives: {int(np.sum(y_test)):,}")
    print(
        f"Unlabelled test observations: "
        f"{int((y_test == 0).sum()):,}"
    )

    # ----------------------------------------------
    # TRAIN AND EVALUATE BOTH MODELS
    # ----------------------------------------------

    all_predictions = []
    all_ranking_results = []
    overall_results = []

    for model_name, features in MODEL_CONFIGURATIONS.items():

        print("\n" + "=" * 70)
        print(f"TRAINING MODEL: {model_name}")
        print("=" * 70)

        print(f"Feature count: {len(features)}")

        for feature in features:
            print(f"  - {feature}")

        X_train = train_data[features].astype(float)
        X_test = test_data[features].astype(float)

        detector = AuthenticationAnomalyDetector(
            contamination=experiment.CONTAMINATION,
            n_estimators=experiment.N_ESTIMATORS,
            random_state=experiment.RANDOM_STATE,
        )

        print("\nTraining Isolation Forest...")

        detector.train(X_train)

        print("Training completed.")

        print("Generating test predictions...")

        model_predictions = detector.predict(X_test)

        output = test_data[
            experiment.METADATA_COLUMNS
        ].copy()

        output["model"] = model_name
        output["actual_label"] = y_test

        output["predicted_label"] = (
            model_predictions["is_anomaly"]
            .astype(int)
            .to_numpy()
        )

        output["anomaly_score"] = (
            model_predictions["anomaly_score"]
            .astype(float)
            .to_numpy()
        )

        all_predictions.append(output)

        # Overall ranking metrics
        scores = output["anomaly_score"].to_numpy()

        roc_auc = roc_auc_score(
            y_test,
            scores,
        )

        average_precision = average_precision_score(
            y_test,
            scores,
        )

        overall_results.append({
            "model": model_name,
            "feature_count": len(features),
            "features": ";".join(features),
            "training_observations": len(X_train),
            "test_observations": len(X_test),
            "known_test_positives": int(np.sum(y_test)),
            "roc_auc": roc_auc,
            "average_precision": average_precision,
        })

        print("\nOverall test ranking metrics:")
        print(f"ROC-AUC: {roc_auc:.6f}")
        print(f"Average Precision: {average_precision:.6f}")

        # Review-capacity metrics
        ranking_results = calculate_ranking_metrics(
            output,
            model_name,
            y_test,
        )

        all_ranking_results.extend(ranking_results)

        print("\nReview-capacity results:")

        for result in ranking_results:
            print(
                f"{result['review_capacity']}: "
                f"Found {result['known_positives_found']} "
                f"of {result['known_positive_observations']} positives | "
                f"Precision: {result['precision']:.6f} | "
                f"Recall: {result['recall']:.6f} | "
                f"Lift: {result['lift']:.2f}x"
            )

        del detector

    # ----------------------------------------------
    # SAVE RESULTS
    # ----------------------------------------------

    print("\n" + "=" * 70)
    print("SAVING PAIRED EXPERIMENT RESULTS")
    print("=" * 70)

    predictions_df = pd.concat(
        all_predictions,
        ignore_index=True,
    )

    ranking_df = pd.DataFrame(
        all_ranking_results
    )

    metrics_df = pd.DataFrame(
        overall_results
    )

    predictions_df.to_csv(
        PREDICTIONS_FILE,
        index=False,
    )

    ranking_df.to_csv(
        RANKING_FILE,
        index=False,
    )

    metrics_df.to_csv(
        METRICS_FILE,
        index=False,
    )

    # ----------------------------------------------
    # COMPARISON SUMMARY
    # ----------------------------------------------

    print("\nOVERALL MODEL COMPARISON")

    print(
        metrics_df[
            [
                "model",
                "feature_count",
                "roc_auc",
                "average_precision",
            ]
        ].to_string(index=False)
    )

    print("\nPAIRED RANKING COMPARISON")

    print(
        ranking_df[
            [
                "model",
                "review_capacity",
                "known_positives_found",
                "precision",
                "recall",
                "lift",
            ]
        ].to_string(index=False)
    )

    print("\n" + "=" * 70)
    print("PAIRED RANKING EXPERIMENT COMPLETED")
    print("=" * 70)

    print(f"\nPredictions: {PREDICTIONS_FILE}")
    print(f"Ranking comparison: {RANKING_FILE}")
    print(f"Overall metrics: {METRICS_FILE}")


if __name__ == "__main__":
    main()
