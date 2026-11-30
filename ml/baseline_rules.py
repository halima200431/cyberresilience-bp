
from pathlib import Path

import pandas as pd
from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data" / "processed"


def main():
    print("=== CYBERRESILIENCE BP : DETECTION CLASSIQUE ===")

    features = ["Flow Packets/s", "Flow Bytes/s", "Label"]

    train = pd.read_csv(
        DATA_DIR / "train.csv",
        usecols=features
    )

    test = pd.read_csv(
        DATA_DIR / "test.csv",
        usecols=features
    )

    # Définir les seuils uniquement avec le trafic normal
    # du jeu d'entraînement, jamais avec les données de test.
    normal_train = train[train["Label"] == 0]

    packets_threshold = normal_train[
        "Flow Packets/s"
    ].quantile(0.99)

    bytes_threshold = normal_train[
        "Flow Bytes/s"
    ].quantile(0.99)

    print("\n=== SEUILS CALCULES ===")
    print(f"Paquets/s : {packets_threshold:.2f}")
    print(f"Octets/s : {bytes_threshold:.2f}")

    # Règle classique : dépassement d'au moins un seuil
    predictions = (
        (test["Flow Packets/s"] > packets_threshold)
        | (test["Flow Bytes/s"] > bytes_threshold)
    ).astype(int)

    y_true = test["Label"]

    tn, fp, fn, tp = confusion_matrix(
        y_true, predictions, labels=[0, 1]
    ).ravel()

    precision = precision_score(
        y_true, predictions, zero_division=0
    )
    recall = recall_score(
        y_true, predictions, zero_division=0
    )
    f1 = f1_score(
        y_true, predictions, zero_division=0
    )
    fpr = fp / (fp + tn) if (fp + tn) else 0

    print("\n=== MATRICE DE CONFUSION ===")
    print(f"Vrais négatifs : {tn}")
    print(f"Faux positifs : {fp}")
    print(f"Faux négatifs : {fn}")
    print(f"Vrais positifs : {tp}")

    print("\n=== PERFORMANCES ===")
    print(f"Précision : {precision:.4f}")
    print(f"Rappel : {recall:.4f}")
    print(f"F1-score : {f1:.4f}")
    print(f"Taux de faux positifs : {fpr:.4f}")

    # Enregistrer les prédictions pour la comparaison
    results = pd.DataFrame({
        "Label": y_true,
        "Prediction_baseline": predictions
    })

    results.to_csv(
        DATA_DIR / "baseline_predictions.csv",
        index=False
    )

    print("\nBASELINE_OK")


if __name__ == "__main__":
    main()
