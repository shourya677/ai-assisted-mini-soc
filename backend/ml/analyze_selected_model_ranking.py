from pathlib import Path

import pandas as pd


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

PREDICTIONS_FILE = Path(
    r"D:\SOC_ML_Data\feature_ablation_results\selected_model_test_predictions.csv"
)

OUTPUT_DIR = Path(
    r"D:\SOC_ML_Data\feature_ablation_results"
)

OUTPUT_FILE = OUTPUT_DIR / "test_ranking_performance.csv"

REVIEW_PERCENTAGES = [1, 2, 5, 10]


# --------------------------------------------------
# LOAD TEST PREDICTIONS
# --------------------------------------------------

def load_predictions():

    if not PREDICTIONS_FILE.exists():
        raise FileNotFoundError(PREDICTIONS_FILE)

    dataframe = pd.read_csv(PREDICTIONS_FILE)

    required_columns = [
        "actual_label",
        "anomaly_score",
    ]

    for column in required_columns:

        if column not in dataframe.columns:
            raise ValueError(
                f"Missing required column: {column}"
            )

    if dataframe.empty:
        raise ValueError("Prediction file is empty.")

    if dataframe[required_columns].isnull().any().any():
        raise ValueError(
            "Actual labels or anomaly scores contain missing values."
        )

    if not set(dataframe["actual_label"].unique()).issubset({0, 1}):
        raise ValueError(
            "Actual labels must contain only 0 and 1."
        )

    if not pd.api.types.is_numeric_dtype(
        dataframe["anomaly_score"]
    ):
        raise ValueError("Anomaly scores must be numeric.")

    return dataframe


# --------------------------------------------------
# RANKING PERFORMANCE ANALYSIS
# --------------------------------------------------

def calculate_ranking_performance(dataframe):

    # Higher anomaly score means more anomalous.
    ranked_data = dataframe.sort_values(
        by="anomaly_score",
        ascending=False,
        kind="mergesort"
    ).reset_index(drop=True)

    total_observations = len(ranked_data)

    total_positives = int(
        ranked_data["actual_label"].sum()
    )

    if total_positives == 0:
        raise ValueError(
            "No known positive labels found in test data."
        )

    overall_prevalence = (
        total_positives / total_observations
    )

    results = []

    print("\n" + "=" * 70)
    print("TEST-SET ANOMALY RANKING PERFORMANCE")
    print("=" * 70)

    print(f"\nTotal test observations: {total_observations:,}")
    print(f"Known positive observations: {total_positives:,}")
    print(
        f"Unlabelled observations: "
        f"{total_observations - total_positives:,}"
    )

    print(
        f"Overall positive prevalence: "
        f"{overall_prevalence * 100:.6f}%"
    )

    print("\nHigher anomaly scores are ranked first.")

    # ------------------------------------------
    # TOP-K REVIEW CAPACITY
    # ------------------------------------------

    for percentage in REVIEW_PERCENTAGES:

        review_count = max(
            1,
            int(total_observations * percentage / 100)
        )

        selected = ranked_data.head(review_count)

        true_positives = int(
            selected["actual_label"].sum()
        )

        unlabelled_count = (
            review_count - true_positives
        )

        precision = (
            true_positives / review_count
        )

        recall = (
            true_positives / total_positives
        )

        lift = (
            precision / overall_prevalence
            if overall_prevalence > 0
            else 0
        )

        results.append({
            "review_percentage": percentage,
            "observations_reviewed": review_count,
            "known_positives_found": true_positives,
            "unlabelled_observations": unlabelled_count,
            "precision": precision,
            "recall": recall,
            "positive_prevalence": overall_prevalence,
            "lift": lift,
        })

    return pd.DataFrame(results)


# --------------------------------------------------
# DISPLAY RESULTS
# --------------------------------------------------

def display_results(results):

    print("\n" + "=" * 70)
    print("RANKING PERFORMANCE RESULTS")
    print("=" * 70)

    for _, row in results.iterrows():

        print(
            f"\nTOP {int(row['review_percentage'])}% "
            f"REVIEW CAPACITY"
        )

        print(
            f"Observations reviewed: "
            f"{int(row['observations_reviewed']):,}"
        )

        print(
            f"Known positives found: "
            f"{int(row['known_positives_found']):,}"
        )

        print(
            f"Unlabelled observations: "
            f"{int(row['unlabelled_observations']):,}"
        )

        print(
            f"Precision: "
            f"{row['precision']:.6f}"
        )

        print(
            f"Recall: "
            f"{row['recall']:.6f}"
        )

        print(
            f"Lift over test prevalence: "
            f"{row['lift']:.2f}x"
        )


# --------------------------------------------------
# MAIN
# --------------------------------------------------

def main():

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print("=" * 70)
    print("SELECTED MODEL RANKING ANALYSIS")
    print("=" * 70)

    dataframe = load_predictions()

    print("\nTest predictions loaded successfully.")

    results = calculate_ranking_performance(
        dataframe
    )

    display_results(results)

    results.to_csv(
        OUTPUT_FILE,
        index=False
    )

    print("\n" + "=" * 70)
    print("RANKING ANALYSIS COMPLETED")
    print("=" * 70)

    print(f"\nResults saved to:\n{OUTPUT_FILE}")


if __name__ == "__main__":
    main()
