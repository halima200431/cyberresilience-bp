
from pathlib import Path
import argparse

import numpy as np
import pandas as pd


BASE_DIR = Path(__file__).resolve().parents[1]
OUTPUT_DIR = BASE_DIR / "data" / "processed"

FEATURE_COLUMNS = [
    "flow_count",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "mean_packets_per_sec",
    "mean_bytes_per_sec",
    "mean_flow_duration",
    "unique_source_ips",
    "unique_destination_ports",
]

NUMERIC_COLUMNS = [
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Packets/s",
    "Flow Bytes/s",
    "Flow Duration",
    "Destination Port",
]


def prepare_windows(input_file):

    df = pd.read_csv(input_file, low_memory=False)
    df.columns = df.columns.str.strip()

    required = NUMERIC_COLUMNS + [
        "Timestamp", "Source IP", "Label"
    ]

    missing = [
        col for col in required
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"Colonnes manquantes : {missing}"
        )

    print("Flux initiaux :", len(df))

    # 1. Verifier les timestamps
    df["Timestamp"] = pd.to_datetime(
        df["Timestamp"].astype("string").str.strip(),
        format="%d/%m/%Y %H:%M",
        errors="coerce"
    )

    if df["Timestamp"].isna().any():
        raise ValueError("Timestamps invalides detectes")

    # 2. Verifier les labels
    df["Label"] = df["Label"].astype("string").str.strip()

    if not df["Label"].isin(["BENIGN", "DDoS"]).all():
        raise ValueError("Labels invalides detectes")

    # 3. Nettoyer les caracteristiques numeriques
    for col in NUMERIC_COLUMNS:

        df[col] = pd.to_numeric(
            df[col], errors="coerce"
        )

        df[col] = df[col].replace(
            [np.inf, -np.inf], np.nan
        )

        invalid_count = int(df[col].isna().sum())

        if invalid_count:
            print(f"Valeurs invalides - {col} : {invalid_count}")

    # Les moyennes ignorent les valeurs invalides.
    # Les flux restent comptes dans le volume total.

    # 4. Trier chronologiquement
    df = df.sort_values(
        "Timestamp", kind="stable"
    )

    # 5. Creer les fenetres d'une minute
    df["window"] = df["Timestamp"].dt.floor("min")

    df["is_attack"] = (
        df["Label"] == "DDoS"
    ).astype(int)

    grouped = df.groupby("window", sort=True)

    # 6. Agreger les caracteristiques
    windows = grouped.agg(
        flow_count=("Label", "size"),

        total_fwd_packets=(
            "Total Fwd Packets", "sum"
        ),

        total_bwd_packets=(
            "Total Backward Packets", "sum"
        ),

        total_fwd_bytes=(
            "Total Length of Fwd Packets", "sum"
        ),

        total_bwd_bytes=(
            "Total Length of Bwd Packets", "sum"
        ),

        mean_packets_per_sec=(
            "Flow Packets/s", "mean"
        ),

        mean_bytes_per_sec=(
            "Flow Bytes/s", "mean"
        ),

        mean_flow_duration=(
            "Flow Duration", "mean"
        ),

        unique_source_ips=(
            "Source IP", "nunique"
        ),

        unique_destination_ports=(
            "Destination Port", "nunique"
        ),

        label=("is_attack", "max")
    )

    # 7. Verifier la continuite temporelle
    intervals = windows.index.to_series().diff().dropna()

    if not intervals.eq(
        pd.Timedelta(minutes=1)
    ).all():
        raise ValueError(
            "Fenetres temporelles non consecutives"
        )

    # 8. Verifier la qualite des caracteristiques
    values = windows[FEATURE_COLUMNS].to_numpy(
        dtype=np.float64
    )

    if not np.isfinite(values).all():
        raise ValueError(
            "Caracteristiques agregees invalides"
        )

    print("Fenetres temporelles :", len(windows))

    print("\nDistribution des fenetres :")
    print(windows["label"].value_counts().sort_index())

    return windows


def build_sequences(windows, sequence_length=5):

    if sequence_length <= 0:
        raise ValueError(
            "La longueur doit etre positive"
        )

    if len(windows) < sequence_length:
        raise ValueError(
            "Nombre de fenetres insuffisant"
        )

    features = windows[
        FEATURE_COLUMNS
    ].to_numpy(dtype=np.float32)

    labels = windows[
        "label"
    ].to_numpy(dtype=np.int64)

    X = []
    y = []

    # Fenetres glissantes, sans melange aleatoire
    for start in range(
        len(windows) - sequence_length + 1
    ):

        end = start + sequence_length

        X.append(features[start:end])

        # Label de la derniere fenetre
        y.append(labels[end - 1])

    return (
        np.asarray(X, dtype=np.float32),
        np.asarray(y, dtype=np.int64)
    )


def main(input_file, sequence_length=5):

    print("=== RESILIX AI - LSTM INPUT PREPARATION ===")

    windows = prepare_windows(input_file)

    X, y = build_sequences(
        windows, sequence_length
    )

    OUTPUT_DIR.mkdir(
        parents=True, exist_ok=True
    )

    # Export des fenetres temporelles
    windows.to_csv(
        OUTPUT_DIR / "lstm_windows.csv",
        index_label="window"
    )

    # Export du prototype des tenseurs
    np.savez_compressed(
        OUTPUT_DIR / "lstm_input_prototype.npz",
        X=X,
        y=y,
        feature_names=np.array(FEATURE_COLUMNS),
        sequence_length=sequence_length,
        window_start=windows.index.strftime(
            "%Y-%m-%d %H:%M:%S"
        ).to_numpy(dtype=str)[:len(X)],
        window_end=windows.index.strftime(
            "%Y-%m-%d %H:%M:%S"
        ).to_numpy(dtype=str)[sequence_length - 1:]
    )

    print("\n=== STRUCTURE LSTM ===")

    print("X.shape :", X.shape)
    print("y.shape :", y.shape)
    print("Nombre de features :", len(FEATURE_COLUMNS))
    print("Timesteps :", sequence_length)

    print("\nDistribution des sequences :")
    print("BENIGN :", int((y == 0).sum()))
    print("DDoS :", int((y == 1).sum()))

    print("\nATTENTION : prototype uniquement.")
    print("Aucun entrainement ni split train/test.")
    print("LSTM_INPUT_PREPARATION_OK")


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--input",
        type=Path,
        required=True
    )

    parser.add_argument(
        "--sequence-length",
        type=int,
        default=5
    )

    args = parser.parse_args()

    main(
        args.input,
        args.sequence_length
    )
