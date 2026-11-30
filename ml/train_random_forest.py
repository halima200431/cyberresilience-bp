
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data" / "processed"
MODEL_DIR = BASE_DIR / "models"


def main():
    print("=== CYBERRESILIENCE BP : RANDOM FOREST ===")

    # 1. Charger les données préparées
    train = pd.read_csv(DATA_DIR / "train.csv")
    test = pd.read_csv(DATA_DIR / "test.csv")

    X_train = train.drop(columns=["Label"])
    y_train = train["Label"]

    X_test = test[X_train.columns]
    y_test = test["Label"]

    print(f"Entrainement : {len(X_train):,} lignes")
    print(f"Test : {len(X_test):,} lignes")
    print(f"Caracteristiques : {X_train.shape[1]}")

    # 2. Initialiser Random Forest
    model = RandomForestClassifier(
        n_estimators=60,
        max_depth=16,
        min_samples_leaf=3,
        random_state=42,
        n_jobs=-1
    )

    # 3. Entrainer le modèle
    print("\nEntrainement en cours...")
    model.fit(X_train, y_train)

    print("Entrainement termine.")

    # 4. Effectuer les prédictions
    predictions = model.predict(X_test)

    # 5. Evaluer le modèle
    tn, fp, fn, tp = confusion_matrix(
        y_test,
        predictions,
        labels=[0, 1]
    ).ravel()

    precision = precision_score(
        y_test, predictions, zero_division=0
    )

    recall = recall_score(
        y_test, predictions, zero_division=0
    )

    f1 = f1_score(
        y_test, predictions, zero_division=0
    )

    fpr = fp / (fp + tn) if (fp + tn) else 0

    print("\n=== MATRICE DE CONFUSION ===")
    print(f"Vrais negatifs : {tn}")
    print(f"Faux positifs : {fp}")
    print(f"Faux negatifs : {fn}")
    print(f"Vrais positifs : {tp}")

    print("\n=== PERFORMANCES RANDOM FOREST ===")
    print(f"Precision : {precision:.4f}")
    print(f"Rappel : {recall:.4f}")
    print(f"F1-score : {f1:.4f}")
    print(f"Taux de faux positifs : {fpr:.4f}")

    # 6. Sauvegarder le modèle
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    joblib.dump(
        model,
        MODEL_DIR / "random_forest.joblib"
    )

    # 7. Sauvegarder les prédictions
    results = pd.DataFrame({
        "Label": y_test.to_numpy(),
        "Prediction_random_forest": predictions
    })

    results.to_csv(
        DATA_DIR / "random_forest_predictions.csv",
        index=False
    )

    # 8. Afficher les caractéristiques importantes
    importance = pd.Series(
        model.feature_importances_,
        index=X_train.columns
    ).sort_values(ascending=False)

    print("\n=== TOP 10 CARACTERISTIQUES ===")
    print(importance.head(10))

    print("\nRANDOM_FOREST_OK")


if __name__ == "__main__":
    main()
