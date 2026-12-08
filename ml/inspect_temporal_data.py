
from pathlib import Path
import hashlib

import pandas as pd


BASE_DIR = Path(__file__).resolve().parents[1]
RAW_DIR = BASE_DIR / "data" / "raw"

TIMESTAMP_FORMATS = [
    "%d/%m/%Y %H:%M:%S",
    "%d/%m/%Y %H:%M",
]

NETWORK_COLUMNS = [
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
]


def compute_sha256(path):
    digest = hashlib.sha256()

    with open(path, "rb") as file:
        for chunk in iter(
            lambda: file.read(1024 * 1024), b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def inspect_dataset(path):
    path = Path(path)

    print("\n" + "=" * 70)
    print("DATASET :", path.name)
    print("=" * 70)

    # 1. Examiner les colonnes
    header = pd.read_csv(path, nrows=0)

    original_columns = header.columns.tolist()
    columns = [col.strip() for col in original_columns]

    print("Taille en octets :", path.stat().st_size)
    print("SHA256 :", compute_sha256(path))
    print("Nombre de colonnes :", len(columns))

    # Charger uniquement les champs utiles
    selected = [
        col for col in original_columns
        if col.strip() in ["Timestamp", "Label"] + NETWORK_COLUMNS
    ]

    df = pd.read_csv(
        path,
        usecols=selected,
        low_memory=False,
        dtype="string"
    )

    df.columns = df.columns.str.strip()

    total = len(df)

    print("Nombre de lignes :", total)

    # 2. Analyser les labels
    print("\n=== DISTRIBUTION DES LABELS ===")

    if "Label" in df.columns:
        df["Label"] = df["Label"].str.strip()
        print(df["Label"].value_counts(dropna=False))

    # 3. Verifier les identifiants reseau
    print("\n=== IDENTIFIANTS RESEAU ===")

    for column in NETWORK_COLUMNS:
        print(f"{column} : {column in df.columns}")

    # 4. Verifier la presence du timestamp
    print("\n=== ANALYSE TEMPORELLE ===")

    if "Timestamp" not in df.columns:
        print("Timestamp present : False")
        print("Statut : BLOCKED_NO_TIMESTAMP")
        print("Sequences temporelles non justifiables.")
        return

    print("Timestamp present : True")

    raw = df["Timestamp"].str.strip()

    missing = raw.isna() | raw.eq("").fillna(False)

    # Premier format : precision a la seconde
    timestamps = pd.to_datetime(
        raw,
        format=TIMESTAMP_FORMATS[0],
        errors="coerce"
    )

    seconds_count = int(timestamps.notna().sum())

    # Deuxieme format : precision a la minute
    minute_timestamps = pd.to_datetime(
        raw.where(timestamps.isna()),
        format=TIMESTAMP_FORMATS[1],
        errors="coerce"
    )

    minutes_count = int(minute_timestamps.notna().sum())

    # Combiner les deux formats
    timestamps = timestamps.fillna(minute_timestamps)

    print("Precision a la seconde :", seconds_count)
    print("Precision a la minute :", minutes_count)

    # Identifier les valeurs invalides
    invalid = timestamps.isna() & ~missing

    valid = timestamps.dropna()

    print("Formats testes :", TIMESTAMP_FORMATS)
    print("Timestamps manquants :", int(missing.sum()))
    print("Timestamps invalides :", int(invalid.sum()))
    print("Timestamps valides :", len(valid))

    validity_rate = (
        100 * len(valid) / total if total else 0
    )

    print(f"Taux de validite : {validity_rate:.4f}%")

    if invalid.any():
        print("\nExemples de timestamps invalides :")
        print(raw[invalid].head(10).to_string(index=False))

    if valid.empty:
        print("Statut : BLOCKED_INVALID_TIMESTAMPS")
        return

    # 5. Verifier les dates
    print("\n=== PERIODE COUVERTE ===")

    print("Date minimale :", valid.min())
    print("Date maximale :", valid.max())
    print("Duree couverte :", valid.max() - valid.min())

    outside_period = (
        (valid < pd.Timestamp("2017-07-03"))
        | (valid >= pd.Timestamp("2017-07-08"))
    )

    print(
        "Timestamps hors periode CICIDS2017 :",
        int(outside_period.sum())
    )

    # 6. Verifier l'ordre des lignes
    print("\n=== ORDRE CHRONOLOGIQUE ===")

    print(
        "Ordre chronologique croissant :",
        valid.is_monotonic_increasing
    )

    differences = valid.diff().dt.total_seconds()

    print(
        "Retours en arriere :",
        int((differences < 0).sum())
    )

    # 7. Etudier les timestamps identiques
    print("\n=== RESOLUTION TEMPORELLE ===")

    print(
        "Timestamps distincts :",
        valid.nunique()
    )

    print(
        "Occurrences repetees apres la premiere :",
        int(valid.duplicated().sum())
    )

    print(
        "Flux partageant un timestamp :",
        int(valid.duplicated(keep=False).sum())
    )

    duplicate_rate = (
        100 * valid.duplicated(keep=False).sum()
        / len(valid)
        if len(valid)
        else 0
    )

    print(
        f"Taux de flux partageant un timestamp : "
        f"{duplicate_rate:.4f}%"
    )

    # Analyser les intervalles apres tri
    ordered = valid.sort_values()

    intervals = (
        ordered.diff()
        .dt.total_seconds()
        .dropna()
    )

    positive_intervals = intervals[intervals > 0]

    if not positive_intervals.empty:
        print(
            "Intervalle positif minimal (s) :",
            positive_intervals.min()
        )

        print(
            "Intervalle positif median (s) :",
            positive_intervals.median()
        )

        print(
            "Intervalle positif maximal (s) :",
            positive_intervals.max()
        )

    # 8. Verifier la temporalite par classe
    if "Label" in df.columns:

        print("\n=== TEMPORALITE PAR CLASSE ===")

        temporal_df = pd.DataFrame({
            "label": df["Label"],
            "timestamp": timestamps
        })

        print(
            temporal_df.groupby(
                "label",
                dropna=False
            )
            .agg(
                total_flows=("timestamp", "size"),
                valid_timestamps=("timestamp", "count"),
                first_timestamp=("timestamp", "min"),
                last_timestamp=("timestamp", "max")
            )
            .to_string()
        )

    # 9. Distribution horaire
    print("\n=== DISTRIBUTION HORAIRE ===")

    if "Label" in df.columns:

        hourly_df = pd.DataFrame({
            "hour": timestamps.dt.hour,
            "label": df["Label"]
        })

        print(
            pd.crosstab(
                hourly_df["hour"],
                hourly_df["label"]
            ).to_string()
        )

    # 10. Distribution par minute
    print("\n=== DISTRIBUTION PAR MINUTE ===")

    if "Label" in df.columns:

        minute_df = pd.DataFrame({
            "minute": timestamps.dt.floor("min"),
            "label": df["Label"]
        })

        print(
            pd.crosstab(
                minute_df["minute"],
                minute_df["label"]
            ).to_string()
        )

    # 11. Informations sur la qualite temporelle
    print("\n=== LIMITATIONS TEMPORELLES ===")

    print(
        "Les timestamps sont interpretes sans "
        "information AM/PM ni fuseau horaire."
    )

    print(
        "La validite syntaxique ne garantit pas "
        "la coherence chronologique reelle."
    )

    if minutes_count > 0:
        print(
            "Attention : certaines dates ont uniquement "
            "une precision a la minute."
        )

    if not valid.is_monotonic_increasing:
        print(
            "Attention : les lignes ne sont pas "
            "ordonnees chronologiquement."
        )

    print("\nStatut : TEMPORAL_INSPECTION_COMPLETED")


def main():
    print("=== RESILIX AI - TEMPORAL DATA AUDIT ===")

    files = sorted(RAW_DIR.glob("*.csv"))

    if not files:
        raise FileNotFoundError(
            "Aucun dataset CSV trouve."
        )

    for path in files:
        inspect_dataset(path)

    print("\n=== TEMPORAL_AUDIT_COMPLETED ===")


if __name__ == "__main__":
    main()
