from pathlib import Path
import pandas as pd

files = {
    "Baseline": Path(
        r"D:\SOC_ML_Data\experiment_results\test_predictions.csv"
    ),
    "Selected Behavioural": Path(
        r"D:\SOC_ML_Data\feature_ablation_results\selected_model_test_predictions.csv"
    ),
}

for name, path in files.items():
    print("\n" + "=" * 60)
    print(name)
    print("=" * 60)

    if not path.exists():
        print("FILE NOT FOUND:", path)
        continue

    df = pd.read_csv(path)

    print("File:", path)
    print("Rows:", len(df))
    print("Columns:", df.columns.tolist())

    if "actual_label" in df.columns:
        print(
            "Label counts:",
            df["actual_label"].value_counts(dropna=False).to_dict()
        )

    if "anomaly_score" in df.columns:
        print(
            "Score range:",
            df["anomaly_score"].min(),
            "to",
            df["anomaly_score"].max()
        )

    print("\nFirst 3 rows:")
    print(df.head(3).to_string(index=False))
