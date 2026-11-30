
from pathlib import Path

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score
)

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data" / "processed"


def main():
    print("=== VALIDATION DE ROBUSTESSE ===")

    train = pd.read_csv(DATA_DIR / "train.csv")
    test = pd.read_csv(DATA_DIR / "test.csv")

    y_train = train["Label"]
    y_test = test["Label"]

    experiments = {
        "Sans Destination Port": [
            "Destination Port"
        ],
        "Sans port ni fenetres TCP": [
            "Destination Port",
            "Init_Win_bytes_forward",
            "Init_Win_bytes_backward"
        ]
    }

    for name, excluded in experiments.items():

        columns = [
            c for c in train.columns
            if c != "Label" and c not in excluded
        ]

        X_train = train[columns]
        X_test = test[columns]

        model = RandomForestClassifier(
            n_estimators=60,
            max_depth=16,
            min_samples_leaf=3,
            random_state=42,
            n_jobs=-1
        )

        model.fit(X_train, y_train)
        predictions = model.predict(X_test)

        tn, fp, fn, tp = confusion_matrix(
            y_test, predictions, labels=[0, 1]
        ).ravel()

        print(f"\n=== {name} ===")
        print(f"Caracteristiques : {len(columns)}")
        print(
            "Precision :",
            round(precision_score(y_test, predictions), 4)
        )
        print(
            "Rappel :",
            round(recall_score(y_test, predictions), 4)
        )
        print(
            "F1-score :",
            round(f1_score(y_test, predictions), 4)
        )
        print("Faux positifs :", fp)
        print("Faux negatifs :", fn)
        print("FPR :", round(fp / (fp + tn), 4))

    print("\nROBUSTESSE_TEST_OK")


if __name__ == "__main__":
    main()
