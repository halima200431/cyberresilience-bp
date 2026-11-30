
from pathlib import Path

import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data" / "processed"

MODELS = {
    "Baseline": (
        "baseline_predictions.csv",
        "Prediction_baseline"
    ),
    "Random Forest": (
        "random_forest_predictions.csv",
        "Prediction_random_forest"
    ),
}


def evaluate():
    print("=== CYBERRESILIENCE BP : COMPARAISON ===")

    y_test = pd.read_csv(
        DATA_DIR / "test.csv",
        usecols=["Label"]
    )["Label"]

    results = []

    for name, (filename, column) in MODELS.items():
        path = DATA_DIR / filename

        if not path.exists():
            raise FileNotFoundError(
                f"Fichier manquant : {path}"
            )

        df = pd.read_csv(path)

        # Vérifier que les prédictions correspondent
        # au même jeu de test et au même ordre.
        if len(df) != len(y_test):
            raise ValueError(
                f"Nombre de lignes incorrect : {name}"
            )

        if not df["Label"].reset_index(
            drop=True
        ).equals(y_test.reset_index(drop=True)):
            raise ValueError(
                f"Etiquettes non alignees : {name}"
            )

        y_pred = df[column]

        tn, fp, fn, tp = confusion_matrix(
            y_test, y_pred, labels=[0, 1]
        ).ravel()

        results.append({
            "Modele": name,
            "Accuracy": accuracy_score(
                y_test, y_pred
            ),
            "Precision": precision_score(
                y_test, y_pred, zero_division=0
            ),
            "Recall": recall_score(
                y_test, y_pred, zero_division=0
            ),
            "F1": f1_score(
                y_test, y_pred, zero_division=0
            ),
            "FPR": (
                fp / (fp + tn)
                if fp + tn > 0 else 0
            ),
            "TP": int(tp),
            "FP": int(fp),
            "FN": int(fn),
            "TN": int(tn),
        })

    comparison = pd.DataFrame(results)

    print("\n=== RESULTATS ===")
    print(
        comparison.to_string(
            index=False,
            float_format=lambda x: f"{x:.4f}"
        )
    )

    comparison.to_csv(
        DATA_DIR / "comparison_metrics.csv",
        index=False
    )

    print("\nCOMPARAISON_OK")


if __name__ == "__main__":
    evaluate()
