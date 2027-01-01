from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import average_precision_score, roc_auc_score


# ---------------------------------------------------------
# CONFIGURATION
# ---------------------------------------------------------

INPUT_FILE = Path(
    r"D:\SOC_ML_Data\paired_comparison_results\paired_test_predictions.csv"
)

OUTPUT_DIR = Path(
    r"D:\SOC_ML_Data\paired_comparison_results"
)

OUTPUT_FILE = OUTPUT_DIR / "bootstrap_confidence_intervals.csv"

N_BOOTSTRAPS = 1000
RANDOM_SEED = 42

RANKING_FRACTIONS = [0.01, 0.05]


# ---------------------------------------------------------
# LOAD AND VALIDATE DATA
# ---------------------------------------------------------

def load_paired_predictions():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Prediction file not found: {INPUT_FILE}"
        )

    df = pd.read_csv(INPUT_FILE)

    required_columns = {
        "window_start",
        "source_user",
        "source_computer",
        "model",
        "actual_label",
        "anomaly_score",
    }

    missing = required_columns - set(df.columns)

    if missing:
        raise ValueError(
            f"Missing required columns: {sorted(missing)}"
        )

    df["model"] = df["model"].astype(str).str.lower()

    baseline = df[
        df["model"].str.contains("baseline", na=False)
    ].copy()

    behavioural = df[
        df["model"].str.contains("behaviour", na=False)
        | df["model"].str.contains("behavior", na=False)
    ].copy()

    if baseline.empty or behavioural.empty:
        raise ValueError(
            "Could not identify both models. "
            f"Found model names: {df['model'].unique().tolist()}"
        )

    keys = [
        "window_start",
        "source_user",
        "source_computer",
    ]

    baseline = baseline[
        keys + ["actual_label", "anomaly_score"]
    ].rename(
        columns={
            "actual_label": "label_baseline",
            "anomaly_score": "score_baseline",
        }
    )

    behavioural = behavioural[
        keys + ["actual_label", "anomaly_score"]
    ].rename(
        columns={
            "actual_label": "label_behavioural",
            "anomaly_score": "score_behavioural",
        }
    )

    paired = baseline.merge(
        behavioural,
        on=keys,
        how="inner",
        validate="one_to_one",
    )

    if len(paired) != len(baseline) or len(paired) != len(behavioural):
        raise ValueError(
            "The two models do not contain exactly the same observations."
        )

    if not (
        paired["label_baseline"]
        == paired["label_behavioural"]
    ).all():
        raise ValueError(
            "Actual labels differ between the two model predictions."
        )

    paired["actual_label"] = paired["label_baseline"]

    paired = paired.drop(
        columns=["label_baseline", "label_behavioural"]
    )

    paired["actual_label"] = paired["actual_label"].astype(int)

    if not set(paired["actual_label"].unique()).issubset({0, 1}):
        raise ValueError("Labels must contain only 0 and 1.")

    if paired[["score_baseline", "score_behavioural"]].isna().any().any():
        raise ValueError("Anomaly scores contain missing values.")

    print("\nPaired data validation successful.")
    print(f"Total paired observations: {len(paired):,}")
    print(
        "Known positives:",
        int(paired["actual_label"].sum()),
    )
    print(
        "Unlabelled observations:",
        int((paired["actual_label"] == 0).sum()),
    )

    return paired


# ---------------------------------------------------------
# METRIC CALCULATIONS
# ---------------------------------------------------------

def calculate_metrics(labels, scores):
    metrics = {
        "ROC_AUC": roc_auc_score(labels, scores),
        "Average_Precision": average_precision_score(
            labels, scores
        ),
    }

    order = np.argsort(-scores, kind="mergesort")

    for fraction in RANKING_FRACTIONS:
        k = max(1, int(len(labels) * fraction))
        top_indices = order[:k]

        precision = labels[top_indices].sum() / k

        percentage = int(fraction * 100)

        metrics[f"Top_{percentage}pct_Precision"] = precision

    return metrics


# ---------------------------------------------------------
# PAIRED STRATIFIED BOOTSTRAP
# ---------------------------------------------------------

def run_bootstrap(paired):
    rng = np.random.default_rng(RANDOM_SEED)

    labels = paired["actual_label"].to_numpy()

    baseline_scores = paired["score_baseline"].to_numpy()
    behavioural_scores = paired["score_behavioural"].to_numpy()

    positive_indices = np.flatnonzero(labels == 1)
    negative_indices = np.flatnonzero(labels == 0)

    if len(positive_indices) < 2 or len(negative_indices) < 2:
        raise ValueError(
            "Not enough positive or unlabelled observations."
        )

    metric_names = [
        "ROC_AUC",
        "Average_Precision",
        "Top_1pct_Precision",
        "Top_5pct_Precision",
    ]

    differences = {
        metric: [] for metric in metric_names
    }

    print(f"\nStarting {N_BOOTSTRAPS:,} bootstrap iterations...")

    for iteration in range(N_BOOTSTRAPS):

        sampled_positive = rng.choice(
            positive_indices,
            size=len(positive_indices),
            replace=True,
        )

        sampled_negative = rng.choice(
            negative_indices,
            size=len(negative_indices),
            replace=True,
        )

        # Both models receive exactly the same sampled rows.
        sampled_indices = np.concatenate(
            [sampled_positive, sampled_negative]
        )

        sampled_labels = labels[sampled_indices]

        baseline_metrics = calculate_metrics(
            sampled_labels,
            baseline_scores[sampled_indices],
        )

        behavioural_metrics = calculate_metrics(
            sampled_labels,
            behavioural_scores[sampled_indices],
        )

        for metric in metric_names:
            difference = (
                behavioural_metrics[metric]
                - baseline_metrics[metric]
            )

            differences[metric].append(difference)

        if (iteration + 1) % 100 == 0:
            print(
                f"Completed {iteration + 1}/{N_BOOTSTRAPS}"
            )

    return differences


# ---------------------------------------------------------
# CONFIDENCE INTERVAL SUMMARY
# ---------------------------------------------------------

def create_summary(differences):
    rows = []

    for metric, values in differences.items():
        values = np.asarray(values)

        lower = np.percentile(values, 2.5)
        upper = np.percentile(values, 97.5)

        rows.append(
            {
                "metric": metric,
                "mean_difference": float(np.mean(values)),
                "median_difference": float(np.median(values)),
                "ci_95_lower": float(lower),
                "ci_95_upper": float(upper),
                "bootstrap_fraction_positive": float(
                    np.mean(values > 0)
                ),
                "bootstrap_iterations": N_BOOTSTRAPS,
            }
        )

    return pd.DataFrame(rows)


# ---------------------------------------------------------
# MAIN
# ---------------------------------------------------------

def main():
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    paired = load_paired_predictions()

    differences = run_bootstrap(paired)

    summary = create_summary(differences)

    summary.to_csv(OUTPUT_FILE, index=False)

    print("\n" + "=" * 65)
    print("BOOTSTRAP CONFIDENCE INTERVAL RESULTS")
    print("=" * 65)

    print(
        summary.to_string(
            index=False,
            float_format=lambda value: f"{value:.6f}",
        )
    )

    print("\nResults saved to:")
    print(OUTPUT_FILE)

    print("\nInterpretation:")
    print(
        "A positive difference favours the Behavioural model."
    )
    print(
        "A 95% interval entirely above zero indicates "
        "a positive difference across the estimated interval."
    )
    print(
        "The bootstrap fraction positive is descriptive; "
        "it is not a formal p-value."
    )


if __name__ == "__main__":
    main()
