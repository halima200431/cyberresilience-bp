
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split


BASE_DIR = Path(__file__).resolve().parents[1]

RAW_FILE = (
    BASE_DIR
    / "data"
    / "raw"
    / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

OUTPUT_DIR = BASE_DIR / "data" / "processed"


def prepare_dataset():
    if not RAW_FILE.exists():
        raise FileNotFoundError(
            f"Dataset introuvable : {RAW_FILE}"
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("=== PRETRAITEMENT CICIDS2017 ===")

    # 1. Charger les données
    df = pd.read_csv(RAW_FILE, low_memory=False)
    df.columns = df.columns.str.strip()

    print(f"Lignes initiales : {len(df):,}")

    if "Label" not in df.columns:
        raise ValueError("Colonne Label introuvable")

    # 2. Conserver uniquement BENIGN et DDoS
    df["Label"] = df["Label"].astype(str).str.strip()

    df = df[
        df["Label"].isin(["BENIGN", "DDoS"])
    ].copy()

    # 3. Encoder les classes
    df["Label"] = df["Label"].map({
        "BENIGN": 0,
        "DDoS": 1
    }).astype("int8")

    # 4. Convertir les caractéristiques en nombres
    feature_columns = [
        col for col in df.columns if col != "Label"
    ]

    for col in feature_columns:
        df[col] = pd.to_numeric(
            df[col], errors="coerce"
        )

    # 5. Nettoyage
    df = df.replace([np.inf, -np.inf], np.nan)

    df = df.dropna()

    df = df.drop_duplicates()

    df = df.reset_index(drop=True)

    print(f"Lignes après nettoyage : {len(df):,}")

    print("\nRepartition des classes :")
    print(df["Label"].value_counts().sort_index())

    # 6. Séparer les caractéristiques et les labels
    X = df.drop(columns=["Label"])
    y = df["Label"]

    # 7. Séparation reproductible 80/20
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    # 8. Reconstruire les fichiers
    train_df = X_train.copy()
    train_df["Label"] = y_train

    test_df = X_test.copy()
    test_df["Label"] = y_test

    # 9. Sauvegarder les données
    train_df.to_csv(
        OUTPUT_DIR / "train.csv",
        index=False
    )

    test_df.to_csv(
        OUTPUT_DIR / "test.csv",
        index=False
    )

    print("\n=== RESULTATS ===")
    print(f"Entrainement : {len(train_df):,} lignes")
    print(f"Test : {len(test_df):,} lignes")
    print(f"Caracteristiques : {X.shape[1]}")

    print("\nNETTOYAGE_OK")


if __name__ == "__main__":
    prepare_dataset()
