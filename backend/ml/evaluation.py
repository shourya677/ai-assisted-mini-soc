import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)


def evaluate_model(y_true, y_pred):
    """
    Evaluate anomaly detection predictions.

    Label convention:
        0 = Normal
        1 = Anomaly
    """

    true_labels = pd.Series(y_true)
    predicted_labels = pd.Series(y_pred)

    if true_labels.empty:
        raise ValueError("Actual labels cannot be empty")

    if len(true_labels) != len(predicted_labels):
        raise ValueError(
            "Actual and predicted labels must have equal lengths"
        )

    if true_labels.isna().any() or predicted_labels.isna().any():
        raise ValueError("Labels cannot contain missing values")

    valid_labels = {0, 1}

    if not set(true_labels.unique()).issubset(valid_labels):
        raise ValueError("Actual labels must contain only 0 and 1")

    if not set(predicted_labels.unique()).issubset(valid_labels):
        raise ValueError("Predicted labels must contain only 0 and 1")

    actual = true_labels.astype(int)
    predicted = predicted_labels.astype(int)

    return {
        "accuracy": accuracy_score(actual, predicted),
        "precision": precision_score(
            actual, predicted, zero_division=0
        ),
        "recall": recall_score(
            actual, predicted, zero_division=0
        ),
        "f1_score": f1_score(
            actual, predicted, zero_division=0
        ),
        "confusion_matrix": confusion_matrix(
            actual, predicted, labels=[0, 1]
        ).tolist(),
    }
