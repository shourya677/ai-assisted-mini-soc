from pathlib import Path

import numpy as np
import pandas as pd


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
            f"Missing required columns: {missing}"
        )

    scores = pd.to_numeric(
        dataframe["anomaly_score"],
        errors="coerce"
    )

    if scores.isna().any() or not np.isfinite(scores).all():
        raise ValueError("Invalid anomaly scores found.")

    dataframe["anomaly_score"] = scores

    print("=" * 65)
    print("ANOMALY SCORE DISTRIBUTION ANALYSIS")
    print("=" * 65)

    print(f"\nTotal test rows: {len(dataframe):,}")

    for label, description in [
        (0, "Unlabelled rows"),
        (1, "Known Red-Team-positive rows"),
    ]:
        subset = dataframe[
            dataframe["actual_label"] == label
        ]

        print("\n" + "-" * 65)
        print(description)
        print("-" * 65)

        print(f"Rows: {len(subset):,}")

        if subset.empty:
            continue

        print(
            subset["anomaly_score"].describe(
                percentiles=[0.25, 0.50, 0.75, 0.90, 0.95, 0.99]
            ).to_string()
        )

        print(
            "Predicted anomalies:",
            int(subset["predicted_label"].sum())
        )

    print("\n" + "=" * 65)
    print("ANOMALY SCORE COMPARISON")
    print("=" * 65)

    normal_scores = dataframe.loc[
        dataframe["actual_label"] == 0,
        "anomaly_score"
    ]

    attack_scores = dataframe.loc[
        dataframe["actual_label"] == 1,
        "anomaly_score"
    ]

    if len(normal_scores) and len(attack_scores):
        print(
            "Unlabelled median score:",
            float(normal_scores.median())
        )

        print(
            "Known Red-Team median score:",
            float(attack_scores.median())
        )

        print(
            "Unlabelled 95th percentile:",
            float(normal_scores.quantile(0.95))
        )

        print(
            "Known Red-Team 95th percentile:",
            float(attack_scores.quantile(0.95))
        )

    print("\nAnalysis completed.")


if __name__ == "__main__":
    main()
