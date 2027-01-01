import pytest

from backend.ml.evaluation import evaluate_model


def test_evaluation_metrics():
    actual = [0, 0, 0, 1, 1]
    predicted = [0, 0, 1, 1, 1]

    result = evaluate_model(actual, predicted)

    assert result["accuracy"] == pytest.approx(0.8)
    assert result["precision"] == pytest.approx(2 / 3)
    assert result["recall"] == pytest.approx(1.0)
    assert result["f1_score"] == pytest.approx(0.8)
    assert result["confusion_matrix"] == [
        [2, 1],
        [0, 2],
    ]


def test_empty_labels():
    with pytest.raises(ValueError):
        evaluate_model([], [])


def test_different_lengths():
    with pytest.raises(ValueError):
        evaluate_model([0, 1], [0])


def test_invalid_actual_labels():
    with pytest.raises(ValueError):
        evaluate_model([0, 1, 2], [0, 1, 1])


def test_invalid_predicted_labels():
    with pytest.raises(ValueError):
        evaluate_model([0, 1], [0, -1])


def test_missing_labels():
    with pytest.raises(ValueError):
        evaluate_model([0, None], [0, 1])
