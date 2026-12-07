
from pathlib import Path
import hashlib
import json

import joblib
import numpy as np
import pandas as pd
import shap
import sklearn

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split


BASE_DIR = Path(__file__).resolve().parents[1]
DATA_PATH = BASE_DIR / "data" / "processed" / "test.csv"
MODEL_PATH = BASE_DIR / "models" / "random_forest.joblib"
OUTPUT_DIR = BASE_DIR / "docs" / "evidence" / "shap"

RANDOM_STATE = 42
SAMPLE_SIZE = 100
ATTACK_CLASS = 1


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for block in iter(lambda: file.read(65536), b""):
            digest.update(block)

    return digest.hexdigest()


def select_sample(test, sample_size=SAMPLE_SIZE):
    """Select a reproducible stratified sample."""

    if sample_size < 2:
        raise ValueError("Sample size must be at least 2.")

    if sample_size >= len(test):
        return test.copy()

    sample, _ = train_test_split(
        test,
        train_size=sample_size,
        random_state=RANDOM_STATE,
        stratify=test["Label"],
    )

    return sample.sort_index()


def select_local_cases(y_true, y_pred):
    """Select one example of each available case."""

    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)

    if y_true.shape != y_pred.shape:
        raise ValueError("Labels and predictions are not aligned.")

    masks = {
        "true_positive": (y_true == 1) & (y_pred == 1),
        "false_negative": (y_true == 1) & (y_pred == 0),
        "true_negative": (y_true == 0) & (y_pred == 0),
    }

    cases = {}

    for name, mask in masks.items():
        indices = np.flatnonzero(mask)

        if len(indices) > 0:
            cases[name] = int(indices[0])

    return cases


def validate_additivity(base_values, values, probabilities):
    """Verify that SHAP reconstructs the model output."""

    reconstructed = (
        np.asarray(base_values)
        + np.asarray(values).sum(axis=1)
    )

    probabilities = np.asarray(probabilities)

    if not np.allclose(
        reconstructed,
        probabilities,
        atol=1e-6,
        rtol=1e-5,
    ):
        raise ValueError(
            "SHAP contributions do not match model probabilities."
        )

    return float(
        np.max(np.abs(reconstructed - probabilities))
    )


def explain_attack_class(explainer, model, X):
    """Explain the probability of the attack class."""

    class_index = list(model.classes_).index(ATTACK_CLASS)

    explanations = explainer(X)

    # Expected shape: samples, features, classes.
    if explanations.values.ndim != 3:
        raise ValueError(
            f"Unexpected SHAP shape: {explanations.values.shape}"
        )

    attack_explanations = explanations[:, :, class_index]

    probabilities = model.predict_proba(X)[:, class_index]

    max_error = validate_additivity(
        attack_explanations.base_values,
        attack_explanations.values,
        probabilities,
    )

    return attack_explanations, probabilities, max_error


def save_plot(filename):
    path = OUTPUT_DIR / filename

    plt.gcf().savefig(
        path,
        dpi=180,
        bbox_inches="tight",
        facecolor="white",
    )

    plt.close("all")
    print(f"PLOT_OK : {filename}")


def main():
    print("=== CYBERRESILIENCE BP : SHAP EXPLAINABILITY ===")

    np.random.seed(RANDOM_STATE)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Load the existing trusted local model.
    model = joblib.load(MODEL_PATH)

    if set(model.classes_) != {0, 1}:
        raise ValueError("Expected binary classes 0 and 1.")

    features = list(model.feature_names_in_)

    print(f"MODEL_LOADED : {type(model).__name__}")
    print(f"Features : {len(features)}")
    print(f"Classes : {model.classes_}")

    # 2. Load and validate the test dataset.
    test = pd.read_csv(DATA_PATH)

    missing = set(features + ["Label"]) - set(test.columns)

    if missing:
        raise ValueError(f"Missing columns: {sorted(missing)}")

    if not test["Label"].isin([0, 1]).all():
        raise ValueError("Invalid test labels.")

    X_test = test[features]
    y_test = test["Label"]

    if not np.isfinite(X_test.to_numpy(dtype=float)).all():
        raise ValueError("Missing or infinite feature values.")

    print(f"Test rows : {len(test)}")

    # 3. Select a stratified global sample.
    sample = select_sample(test)
    X_sample = sample[features]

    print(f"\nSHAP_SAMPLE_OK : {len(sample)} rows")
    print(sample["Label"].value_counts().to_string())

    # 4. Create TreeExplainer.
    # Random Forest raw outputs correspond to class probabilities.
    explainer = shap.TreeExplainer(
        model,
        feature_perturbation="tree_path_dependent",
        model_output="raw",
    )

    print("\nCalculating global SHAP values...")

    global_exp, _, global_error = explain_attack_class(
        explainer,
        model,
        X_sample,
    )

    print(f"SHAP_GLOBAL_OK : {global_exp.values.shape}")
    print(f"Maximum additivity error : {global_error:.10f}")

    # 5. Global feature importance.
    importance = pd.Series(
        np.abs(global_exp.values).mean(axis=0),
        index=features,
    ).sort_values(ascending=False)

    print("\n=== TOP 10 SHAP FEATURES ===")
    print(importance.head(10).to_string())

    shap.plots.bar(
        global_exp,
        max_display=12,
        show=False,
    )

    save_plot("01_shap_global_importance.png")

    # 6. Global beeswarm visualization.
    shap.plots.beeswarm(
        global_exp,
        max_display=12,
        show=False,
    )

    save_plot("02_shap_beeswarm.png")

    # 7. Select local cases from the complete test set.
    predictions = model.predict(X_test)

    cases = select_local_cases(y_test, predictions)

    filenames = {
        "true_positive": "03_shap_true_positive.png",
        "false_negative": "04_shap_false_negative.png",
        "true_negative": "05_shap_true_negative.png",
    }

    local_results = []

    for case_name, filename in filenames.items():

        if case_name not in cases:
            print(f"CASE_UNAVAILABLE : {case_name}")
            continue

        index = cases[case_name]
        X_local = X_test.iloc[[index]]

        local_exp, probabilities, error = explain_attack_class(
            explainer,
            model,
            X_local,
        )

        explanation = local_exp[0]
        probability = float(probabilities[0])

        shap.plots.waterfall(
            explanation,
            max_display=12,
            show=False,
        )

        save_plot(filename)

        order = np.argsort(
            -np.abs(explanation.values)
        )[:10]

        top_contributions = [
            {
                "feature": features[int(i)],
                "shap_value": float(explanation.values[i]),
            }
            for i in order
        ]

        local_results.append({
            "case": case_name,
            "test_row_index": index,
            "true_label": int(y_test.iloc[index]),
            "predicted_label": int(predictions[index]),
            "attack_probability": probability,
            "base_value": float(explanation.base_values),
            "sum_shap_values": float(
                explanation.values.sum()
            ),
            "additivity_error": error,
            "top_contributions": top_contributions,
            "plot": filename,
        })

        print(f"\nLOCAL_EXPLANATION_OK : {case_name}")
        print(f"True label : {y_test.iloc[index]}")
        print(f"Prediction : {predictions[index]}")
        print(f"Attack probability : {probability:.6f}")

    if not local_results:
        raise RuntimeError("No local explanation generated.")

    # 8. Save reproducibility and explanation metadata.
    summary = {
        "project": "CyberResilience BP",
        "experiment": "E0",
        "model": "RandomForestClassifier",
        "dataset": "CICIDS2017",
        "classification": "binary",
        "explained_class": 1,
        "explained_output": "attack_probability",
        "explainer": "TreeExplainer",
        "feature_perturbation": "tree_path_dependent",
        "model_output": "raw",
        "random_state": RANDOM_STATE,
        "sampling": "stratified",
        "test_rows": len(test),
        "sample_size": len(sample),
        "sample_indices": [
            int(i) for i in sample.index
        ],
        "sample_class_distribution": {
            str(k): int(v)
            for k, v in sample["Label"].value_counts().items()
        },
        "versions": {
            "shap": shap.__version__,
            "sklearn": sklearn.__version__,
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "matplotlib": matplotlib.__version__,
        },
        "model_sha256": sha256_file(MODEL_PATH),
        "test_dataset_sha256": sha256_file(DATA_PATH),
        "global_additivity_error": global_error,
        "global_importance": [
            {
                "feature": name,
                "mean_absolute_shap": float(value),
            }
            for name, value in importance.items()
        ],
        "local_explanations": local_results,
        "limitations": [
            "SHAP explains model predictions, not proven causal relationships.",
            "Correlated features can affect attribution.",
            "The global explanation is limited to the selected sample.",
            "E0 results do not establish real-world generalization.",
            "Class 1 means attack, not a specific attack type.",
            "Model probabilities are not necessarily calibrated.",
        ],
    }

    summary_path = OUTPUT_DIR / "shap_summary.json"

    with summary_path.open("w", encoding="utf-8") as file:
        json.dump(summary, file, indent=4, ensure_ascii=False)

    print("\nSHAP_SUMMARY_OK")
    print(f"Results : {OUTPUT_DIR}")
    print("\nSHAP_EXPLAINABILITY_OK")


if __name__ == "__main__":
    main()
