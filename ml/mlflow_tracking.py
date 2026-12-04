
from pathlib import Path
import hashlib
import sys

import joblib
import mlflow
import numpy as np
import pandas as pd
import sklearn

from evaluate import evaluate


BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data" / "processed"
MODEL_PATH = BASE_DIR / "models" / "random_forest.joblib"

TRACKING_URI = "http://127.0.0.1:5000"
EXPERIMENT_NAME = "CyberResilience-BP-E0"


def sha256_file(path):
    digest = hashlib.sha256()

    with path.open("rb") as file:
        for block in iter(lambda: file.read(65536), b""):
            digest.update(block)

    return digest.hexdigest()


def get_metrics(row):
    return {
        "accuracy": float(row["Accuracy"]),
        "precision": float(row["Precision"]),
        "recall": float(row["Recall"]),
        "f1_score": float(row["F1"]),
        "fpr": float(row["FPR"]),
        "true_positives": int(row["TP"]),
        "false_positives": int(row["FP"]),
        "false_negatives": int(row["FN"]),
        "true_negatives": int(row["TN"]),
    }


def log_evaluation(row):
    metrics = get_metrics(row)

    mlflow.log_metrics(metrics)
    mlflow.log_dict(metrics, "evaluation/metrics.json")

    mlflow.log_dict(
        {
            "labels": [0, 1],
            "matrix": [
                [metrics["true_negatives"],
                 metrics["false_positives"]],
                [metrics["false_negatives"],
                 metrics["true_positives"]],
            ],
        },
        "evaluation/confusion_matrix.json",
    )


def main():
    print("=== CYBERRESILIENCE BP : MLFLOW TRACKING ===")

    required_files = [
        DATA_DIR / "train.csv",
        DATA_DIR / "test.csv",
        DATA_DIR / "baseline_predictions.csv",
        DATA_DIR / "random_forest_predictions.csv",
        MODEL_PATH,
    ]

    for path in required_files:
        if not path.is_file():
            raise FileNotFoundError(f"Fichier manquant : {path}")

    # 1. Reutiliser les donnees et le modele existants
    train = pd.read_csv(
        DATA_DIR / "train.csv",
        usecols=["Flow Packets/s", "Flow Bytes/s", "Label"],
    )

    test = pd.read_csv(DATA_DIR / "test.csv")

    baseline_saved = pd.read_csv(
        DATA_DIR / "baseline_predictions.csv"
    )

    rf_saved = pd.read_csv(
        DATA_DIR / "random_forest_predictions.csv"
    )

    # Charger uniquement le modele local de confiance
    model = joblib.load(MODEL_PATH)

    # 2. Verifier les predictions existantes
    for df, column in [
        (baseline_saved, "Prediction_baseline"),
        (rf_saved, "Prediction_random_forest"),
    ]:
        if not df["Label"].equals(test["Label"]):
            raise ValueError("Etiquettes non alignees.")

        if not df[column].isin([0, 1]).all():
            raise ValueError("Predictions non binaires.")

    if not test["Label"].isin([0, 1]).all():
        raise ValueError("Labels de test invalides.")

    # 3. Retrouver les seuils reels de la baseline
    normal_train = train[train["Label"] == 0]

    if normal_train.empty:
        raise ValueError("Trafic normal absent du train.")

    packets_threshold = float(
        normal_train["Flow Packets/s"].quantile(0.99)
    )

    bytes_threshold = float(
        normal_train["Flow Bytes/s"].quantile(0.99)
    )

    baseline_predictions = (
        (test["Flow Packets/s"] > packets_threshold)
        | (test["Flow Bytes/s"] > bytes_threshold)
    ).astype(int)

    if not np.array_equal(
        baseline_predictions,
        baseline_saved["Prediction_baseline"],
    ):
        raise ValueError("Predictions baseline incoherentes.")

    # Verifier le Random Forest sans le reentrainer
    features = list(model.feature_names_in_)
    rf_predictions = model.predict(test[features])

    if not np.array_equal(
        rf_predictions,
        rf_saved["Prediction_random_forest"],
    ):
        raise ValueError("Predictions Random Forest incoherentes.")

    # 4. Reutiliser le script d'evaluation existant
    evaluate()

    comparison = pd.read_csv(
        DATA_DIR / "comparison_metrics.csv"
    ).set_index("Modele")

    # 5. Connexion au serveur MLflow local
    mlflow.set_tracking_uri(TRACKING_URI)
    mlflow.set_experiment(EXPERIMENT_NAME)

    common_params = {
        "dataset": "CICIDS2017",
        "protocol": "E0",
        "task": "binary_classification",
        "train_rows": len(train),
        "test_rows": len(test),
        "python_version": sys.version.split()[0],
        "sklearn_version": sklearn.__version__,
        "mlflow_version": mlflow.__version__,
    }

    dataset_manifest = {
        "train_sha256": sha256_file(DATA_DIR / "train.csv"),
        "test_sha256": sha256_file(DATA_DIR / "test.csv"),
    }

    # 6. Run Baseline
    with mlflow.start_run(run_name="Baseline_Rules_E0") as run:

        mlflow.set_tags({
            "detector": "baseline",
            "protocol": "E0",
            "run_type": "existing_results_evaluation",
        })

        baseline_params = {
            "percentile": 0.99,
            "packets_threshold": packets_threshold,
            "bytes_threshold": bytes_threshold,
            "threshold_source": "normal_training_traffic",
            "rule_operator": "OR",
            "n_features": 2,
        }

        mlflow.log_params(common_params)
        mlflow.log_params(baseline_params)

        log_evaluation(comparison.loc["Baseline"])

        mlflow.log_dict(
            baseline_params,
            "model/baseline_config.json",
        )

        mlflow.log_dict(
            dataset_manifest,
            "data/dataset_manifest.json",
        )

        print(f"BASELINE_LOGGED : {run.info.run_id}")

    # 7. Run Random Forest
    with mlflow.start_run(run_name="Random_Forest_E0") as run:

        mlflow.set_tags({
            "detector": "random_forest",
            "protocol": "E0",
            "run_type": "existing_results_evaluation",
        })

        mlflow.log_params(common_params)
        mlflow.log_params(model.get_params())

        mlflow.log_param("n_features", model.n_features_in_)
        mlflow.log_param(
            "model_sha256",
            sha256_file(MODEL_PATH),
        )

        log_evaluation(comparison.loc["Random Forest"])

        mlflow.log_artifact(
            str(MODEL_PATH),
            artifact_path="model",
        )

        mlflow.log_dict(
            {"features": features},
            "model/feature_schema.json",
        )

        mlflow.log_dict(
            dataset_manifest,
            "data/dataset_manifest.json",
        )

        print(f"RANDOM_FOREST_LOGGED : {run.info.run_id}")

    print("\nMLFLOW_TRACKING_OK")
    print(f"Interface : {TRACKING_URI}")
    print(f"Experience : {EXPERIMENT_NAME}")


if __name__ == "__main__":
    main()
