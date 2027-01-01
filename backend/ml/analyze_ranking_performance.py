from pathlib import Path

import numpy as np
import pandas as pd

from sklearn.metrics import (
    roc_auc_score,
    average_precision_score,
    precision_recall_curve,
)


PREDICTIONS_FILE = Path(
    r"D:\SOC_ML_Data\experiment_results\test_predictions.csv"
)


def main():
    if not PREDICTIONS_FILE.exists():
        raise FileNotFoundError(PREDICTIONS_FILE)

    dataframe = pd.read_csv(PREDICTIONS_FILE)

    required_columns = [
        "actual_label",
        "predicted_label",
        "anomaly_score",
    ]

    missing = [
        column
        for column in required_columns
        if column not in dataframe.columns
    ]

    if missing:
        raise ValueError(
            f"Missing columns: {missing}"
        )

    y_true = dataframe["actual_label"].to_numpy(dtype=int)

    scores = dataframe["anomaly_score"].to_numpy(dtype=float)

    y_pred = dataframe["predicted_label"].to_numpy(dtype=int)

    if not np.isfinite(scores).all():
        raise ValueError("Anomaly scores contain invalid values.")

    if set(np.unique(y_true)) != {0, 1}:
        raise ValueError(
            "Both positive and unlabelled samples are required."
        )

    print("=" * 65)
    print("ISOLATION FOREST RANKING PERFORMANCE")
    print("=" * 65)

    print(f"\nTotal samples: {len(y_true):,}")
    print(f"Known positive samples: {int(y_true.sum()):,}")
    print(f"Unlabelled samples: {int((y_true == 0).sum()):,}")

    # Higher anomaly scores indicate more anomalous observations.
    roc_auc = roc_auc_score(y_true, scores)

    average_precision = average_precision_score(
        y_true,
        scores
    )

    print("\n" + "-" * 65)
    print("RANKING METRICS")
    print("-" * 65)

    print(f"ROC-AUC: {roc_auc:.6f}")
    print(f"Average Precision: {average_precision:.6f}")

    print("\n" + "-" * 65)
    print("CURRENT THRESHOLD PERFORMANCE")
    print("-" * 65)

    true_positive = int(
        ((y_true == 1) & (y_pred == 1)).sum()
    )

    false_positive = int(
        ((y_true == 0) & (y_pred == 1)).sum()
    )

    false_negative = int(
        ((y_true == 1) & (y_pred == 0)).sum()
    )

    precision = (
        true_positive / (true_positive + false_positive)
        if true_positive + false_positive
        else 0.0
    )

    recall = (
        true_positive / (true_positive + false_negative)
        if true_positive + false_negative
        else 0.0
    )

    print(f"True positives: {true_positive}")
    print(f"False positives: {false_positive}")
    print(f"False negatives: {false_negative}")
    print(f"Precision: {precision:.6f}")
    print(f"Recall: {recall:.6f}")

    print("\n" + "-" * 65)
    print("TOP-RANKED ANOMALY ANALYSIS")
    print("-" * 65)

    ranking = dataframe.sort_values(
        "anomaly_score",
        ascending=False
    ).reset_index(drop=True)

    for percentage in [1, 2, 5, 10]:
        top_count = max(
            1,
            int(len(ranking) * percentage / 100)
        )

        top_rows = ranking.head(top_count)

        detected = int(
            top_rows["actual_label"].sum()
        )

        print(
            f"Top {percentage:2d}%: "
            f"{detected}/{int(y_true.sum())} "
            f"known positive rows found "
            f"in {top_count:,} observations"
        )

    print("\n" + "-" * 65)
    print("SCORE THRESHOLD INFORMATION")
    print("-" * 65)

    precision_values, recall_values, thresholds = (
        precision_recall_curve(y_true, scores)
    )

    if len(thresholds):
        print(
            "Highest anomaly score:",
            float(scores.max())
        )

        print(
            "Lowest anomaly score:",
            float(scores.min())
        )

        print(
            "Number of distinct anomaly scores:",
            int(len(np.unique(scores)))
        )

    print("\nAnalysis completed.")

    print(
        "\nNote: Label 0 means no Red-Team label was found; "
        "it does not establish that an observation is benign."
    )


if __name__ == "__main__":
    main()
