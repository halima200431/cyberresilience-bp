
import hashlib
import importlib
from pathlib import Path
from unittest.mock import Mock

import pytest


@pytest.fixture
def tracking(monkeypatch):
    ml_dir = Path(__file__).resolve().parents[1] / "ml"
    monkeypatch.syspath_prepend(str(ml_dir))
    return importlib.import_module("mlflow_tracking")


@pytest.fixture
def evaluation_row():
    return {
        "Accuracy": 0.95,
        "Precision": 0.96,
        "Recall": 0.94,
        "F1": 0.95,
        "FPR": 0.04,
        "TP": 94,
        "FP": 4,
        "FN": 6,
        "TN": 96,
    }


def test_get_metrics(tracking, evaluation_row):
    metrics = tracking.get_metrics(evaluation_row)

    assert metrics["accuracy"] == 0.95
    assert metrics["precision"] == 0.96
    assert metrics["recall"] == 0.94
    assert metrics["f1_score"] == 0.95
    assert metrics["fpr"] == 0.04
    assert metrics["true_positives"] == 94
    assert metrics["false_positives"] == 4
    assert metrics["false_negatives"] == 6
    assert metrics["true_negatives"] == 96


def test_sha256_file(tracking, tmp_path):
    file = tmp_path / "sample.txt"
    content = b"CyberResilience BP"
    file.write_bytes(content)

    expected = hashlib.sha256(content).hexdigest()

    assert tracking.sha256_file(file) == expected


def test_log_evaluation(
    tracking, evaluation_row, monkeypatch
):
    mock_mlflow = Mock()
    monkeypatch.setattr(tracking, "mlflow", mock_mlflow)

    tracking.log_evaluation(evaluation_row)

    expected_metrics = tracking.get_metrics(evaluation_row)

    mock_mlflow.log_metrics.assert_called_once_with(
        expected_metrics
    )

    mock_mlflow.log_dict.assert_any_call(
        expected_metrics,
        "evaluation/metrics.json",
    )

    mock_mlflow.log_dict.assert_any_call(
        {
            "labels": [0, 1],
            "matrix": [[96, 4], [6, 94]],
        },
        "evaluation/confusion_matrix.json",
    )
