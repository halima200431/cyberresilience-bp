
from pathlib import Path
import argparse

import pandas as pd


BASE_DIR = Path(__file__).resolve().parents[1]

ORIGINAL_FILE = (
    BASE_DIR / "data" / "raw"
    / "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
)


def compare_versions(original_file, temporal_file):

    original = pd.read_csv(
        original_file,
        low_memory=False
    )

    temporal = pd.read_csv(
        temporal_file,
        low_memory=False
    )

    original.columns = original.columns.str.strip()
    temporal.columns = temporal.columns.str.strip()

    print("=== RESILIX AI - DATASET COMPARISON ===")

    print("Lignes version originale :", len(original))
    print("Lignes version temporelle :", len(temporal))

    common_columns = [
        col for col in original.columns
        if col in temporal.columns
    ]

    missing_columns = [
        col for col in original.columns
        if col not in temporal.columns
    ]

    additional_columns = [
        col for col in temporal.columns
        if col not in original.columns
    ]

    print("Colonnes communes :", len(common_columns))
    print("Colonnes manquantes :", missing_columns)
    print("Colonnes supplementaires :", additional_columns)

    if len(original) != len(temporal):
        print("Statut : DIFFERENT_ROW_COUNT")
        return False

    if not common_columns:
        print("Statut : NO_COMMON_COLUMNS")
        return False

    if "Label" in common_columns:
        original["Label"] = (
            original["Label"].astype("string").str.strip()
        )

        temporal["Label"] = (
            temporal["Label"].astype("string").str.strip()
        )

    print("\n=== COMPARAISON LIGNE PAR LIGNE ===")

    matching_rows = pd.Series(
        True,
        index=original.index
    )

    differences = {}

    for column in common_columns:

        left = original[column]
        right = temporal[column]

        equal = (
            left.eq(right)
            | (left.isna() & right.isna())
        ).fillna(False)

        mismatch_count = int((~equal).sum())

        if mismatch_count:
            differences[column] = mismatch_count

        matching_rows &= equal

    matched = int(matching_rows.sum())

    print("Lignes identiques :", matched)
    print("Lignes differentes :", len(original) - matched)

    rate = (
        100 * matched / len(original)
        if len(original) else 0
    )

    print(f"Taux de correspondance : {rate:.4f}%")

    print("\n=== DIFFERENCES PAR COLONNE ===")

    if differences:
        for column, count in differences.items():
            print(f"{column} : {count}")
    else:
        print("Aucune difference detectee.")

    if "Label" in common_columns:
        labels_equal = original["Label"].equals(
            temporal["Label"]
        )

        print("\nLabels identiques ligne par ligne :",
              labels_equal)

    print("\n=== CONCLUSION ===")

    if (
        matched == len(original)
        and not missing_columns
        and len(original) > 0
    ):
        print("Statut : DATASET_ALIGNMENT_OK")
        return True

    print("Statut : DATASET_ALIGNMENT_TO_REVIEW")
    return False


if __name__ == "__main__":

    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--original",
        type=Path,
        default=ORIGINAL_FILE
    )

    parser.add_argument(
        "--temporal",
        type=Path,
        required=True
    )

    args = parser.parse_args()

    compare_versions(
        args.original,
        args.temporal
    )
