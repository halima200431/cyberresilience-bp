
from pathlib import Path
import argparse

import numpy as np
import pandas as pd


BASE_DIR = Path(__file__).resolve().parents[1]

RAW_FILE = (
    BASE_DIR / "data" / "raw"
    / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)

OUTPUT_FILE = (
    BASE_DIR / "data" / "processed"
    / "splunk_events.csv"
)

COLUMN_MAPPING = {
    "Destination Port": "destination_port",
    "Flow Duration": "flow_duration",
    "Flow Packets/s": "flow_packets_per_sec",
    "Flow Bytes/s": "flow_bytes_per_sec",
    "Total Fwd Packets": "total_fwd_packets",
    "Total Backward Packets": "total_backward_packets",
    "Label": "label",
}


def prepare_splunk_data(
    input_file=RAW_FILE,
    output_file=OUTPUT_FILE,
    max_rows=10000,
):
    input_file = Path(input_file)
    output_file = Path(output_file)

    if max_rows <= 0:
        raise ValueError("max_rows doit etre positif")

    if not input_file.exists():
        raise FileNotFoundError(
            f"Dataset introuvable : {input_file}"
        )

    print("=== RESILIX AI - SPLUNK DATA PREPARATION ===")

    # 1. Charger le dataset
    df = pd.read_csv(input_file, low_memory=False)

    df.columns = df.columns.str.strip()

    print(f"Lignes initiales : {len(df)}")

    # 2. Verifier les colonnes obligatoires
    missing = [
        col for col in COLUMN_MAPPING
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Colonnes manquantes : {missing}"
        )

    # 3. Selectionner et renommer les champs
    df = df[list(COLUMN_MAPPING)].copy()
    df = df.rename(columns=COLUMN_MAPPING)

    # Reference a la ligne de donnees originale
    df["source_row"] = df.index + 1

    # 4. Nettoyer les labels
    df["label"] = df["label"].astype("string").str.strip()

    df = df[
        df["label"].isin(["BENIGN", "DDoS"])
    ].copy()

    # 5. Convertir les champs numeriques
    numeric_columns = [
        col for col in COLUMN_MAPPING.values()
        if col != "label"
    ]

    for col in numeric_columns:
        df[col] = pd.to_numeric(
            df[col], errors="coerce"
        )

    # 6. Supprimer les valeurs invalides
    df = df.replace([np.inf, -np.inf], np.nan)

    df = df.dropna(
        subset=numeric_columns + ["label"]
    )

    if df.empty:
        raise ValueError("Aucun evenement valide")

    print(f"Lignes valides : {len(df)}")

    # 7. Echantillonnage reproductible
    if len(df) > max_rows:
        df = df.sample(
            n=max_rows,
            random_state=42
        )

    # Restaurer l'ordre du fichier original
    df = df.sort_values("source_row")

    # 8. Identifier le contexte academique
    df["simulation"] = True

    # 9. Exporter le fichier pour Splunk
    output_file.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    df.to_csv(output_file, index=False)

    # 10. Afficher le bilan
    print("\n=== RESULTATS ===")
    print(f"Evenements exportes : {len(df)}")

    print("\nDistribution des labels :")
    print(df["label"].value_counts())

    print(f"\nFichier genere : {output_file}")
    print("SPLUNK_DATA_PREPARATION_OK")

    return df


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--input", type=Path, default=RAW_FILE
    )

    parser.add_argument(
        "--output", type=Path, default=OUTPUT_FILE
    )

    parser.add_argument(
        "--limit", type=int, default=10000
    )

    args = parser.parse_args()

    prepare_splunk_data(
        args.input,
        args.output,
        args.limit
    )
