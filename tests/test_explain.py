
import importlib
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import shap

from sklearn.ensemble import RandomForestClassifier


@pytest.fixture
def explain(monkeypatch):
    ml_dir = Path(__file__).resolve().parents[1] / "ml"
    monkeypatch.syspath_prepend(str(ml_dir))
    return importlib.import_module("explain")


def test_stratified_sample_reproducibility(explain):
    data = pd.DataFrame({
        "feature": np.arange(200),
        "Label": [0] * 80 + [1] * 120,
    })

    sample1 = explain.select_sample(data, 100)
    sample2 = explain.select_sample(data, 100)

    assert len(sample1) == 100
    assert sample1.index.is_unique

    pd.testing.assert_frame_equal(sample1, sample2)

    assert sample1["Label"].value_counts().to_dict() == {
        0: 40,
        1: 60,
    }


def test_select_local_cases(explain):
    y_true = [0, 1, 1, 0]
    y_pred = [0, 1, 0, 1]

    cases = explain.select_local_cases(y_true, y_pred)

    assert cases == {
        "true_positive": 1,
        "false_negative": 2,
        "true_negative": 0,
    }


def test_missing_local_case(explain):
    cases = explain.select_local_cases(
        [0, 1],
        [0, 1],
    )

    assert "false_negative" not in cases


def test_valid_additivity(explain):
    base_values = np.array([0.5, 0.5])

    values = np.array([
        [0.2, 0.1],
        [-0.2, -0.1],
    ])

    probabilities = np.array([0.8, 0.2])

    error = explain.validate_additivity(
        base_values,
        values,
        probabilities,
    )

    assert error < 1e-6


def test_invalid_additivity(explain):
    with pytest.raises(ValueError):
        explain.validate_additivity(
            np.array([0.5]),
            np.array([[0.1, 0.2]]),
            np.array([0.1]),
        )


def test_shap_random_forest_integration(explain):
    X = pd.DataFrame({
        "feature_a": [0, 1, 2, 3, 4, 5, 6, 7],
        "feature_b": [1, 0, 1, 0, 1, 0, 1, 0],
    })

    y = [0, 0, 0, 0, 1, 1, 1, 1]

    model = RandomForestClassifier(
        n_estimators=5,
        max_depth=3,
        random_state=42,
    )

    model.fit(X, y)

    explainer = shap.TreeExplainer(
        model,
        feature_perturbation="tree_path_dependent",
        model_output="raw",
    )

    explanations, probabilities, error = (
        explain.explain_attack_class(
            explainer,
            model,
            X,
        )
    )

    assert explanations.values.shape == (8, 2)

    np.testing.assert_allclose(
        probabilities,
        model.predict_proba(X)[:, 1],
    )

    assert error < 1e-6
