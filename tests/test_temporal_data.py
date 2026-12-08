
import hashlib

import pandas as pd

from ml.inspect_temporal_data import (
    inspect_dataset,
    compute_sha256,
)


def test_sha256(tmp_path):
    path = tmp_path / "sample.csv"
    content = b"Label\nBENIGN\n"
    path.write_bytes(content)

    expected = hashlib.sha256(content).hexdigest()

    assert compute_sha256(path) == expected


def test_missing_timestamp_column(tmp_path, capsys):
    path = tmp_path / "friday.csv"

    pd.DataFrame({
        "Destination Port": [80, 443],
        "Label": ["BENIGN", "DDoS"]
    }).to_csv(path, index=False)

    inspect_dataset(path)

    output = capsys.readouterr().out

    assert "Timestamp present : False" in output
    assert "BLOCKED_NO_TIMESTAMP" in output


def test_valid_timestamps(tmp_path, capsys):
    path = tmp_path / "monday.csv"

    pd.DataFrame({
        "Timestamp": [
            "03/07/2017 08:00:01",
            "03/07/2017 08:00:02",
            "03/07/2017 08:00:03"
        ],
        "Label": ["BENIGN"] * 3
    }).to_csv(path, index=False)

    inspect_dataset(path)

    output = capsys.readouterr().out

    assert "Timestamps valides : 3" in output
    assert "Timestamps invalides : 0" in output
    assert "Timestamps manquants : 0" in output
    assert "Ordre chronologique croissant : True" in output
    assert "TEMPORAL_INSPECTION_COMPLETED" in output


def test_invalid_and_missing_timestamps(tmp_path, capsys):
    path = tmp_path / "invalid.csv"

    pd.DataFrame({
        "Timestamp": [
            "03/07/2017 08:00:01",
            "invalid-date",
            None
        ],
        "Label": ["BENIGN"] * 3
    }).to_csv(path, index=False)

    inspect_dataset(path)

    output = capsys.readouterr().out

    assert "Timestamps valides : 1" in output
    assert "Timestamps invalides : 1" in output
    assert "Timestamps manquants : 1" in output


def test_unsorted_timestamps(tmp_path, capsys):
    path = tmp_path / "unsorted.csv"

    pd.DataFrame({
        "Timestamp": [
            "03/07/2017 08:00:03",
            "03/07/2017 08:00:01",
            "03/07/2017 08:00:02"
        ],
        "Label": ["BENIGN"] * 3
    }).to_csv(path, index=False)

    inspect_dataset(path)

    output = capsys.readouterr().out

    assert "Ordre chronologique croissant : False" in output
    assert "Retours en arriere : 1" in output


def test_duplicate_timestamps(tmp_path, capsys):
    path = tmp_path / "duplicates.csv"

    pd.DataFrame({
        "Timestamp": [
            "03/07/2017 08:00:01",
            "03/07/2017 08:00:01",
            "03/07/2017 08:00:02"
        ],
        "Label": ["BENIGN"] * 3
    }).to_csv(path, index=False)

    inspect_dataset(path)

    output = capsys.readouterr().out

    assert "Timestamps distincts : 2" in output
    assert "Occurrences repetees apres la premiere : 1" in output
    assert "Flux partageant un timestamp : 2" in output


def test_all_invalid_timestamps(tmp_path, capsys):
    path = tmp_path / "all_invalid.csv"

    pd.DataFrame({
        "Timestamp": ["invalid", "unknown"],
        "Label": ["BENIGN", "DDoS"]
    }).to_csv(path, index=False)

    inspect_dataset(path)

    output = capsys.readouterr().out

    assert "Timestamps valides : 0" in output
    assert "BLOCKED_INVALID_TIMESTAMPS" in output


def test_outside_collection_period(tmp_path, capsys):
    path = tmp_path / "outside_period.csv"

    pd.DataFrame({
        "Timestamp": [
            "03/07/2017 08:00:01",
            "10/07/2017 08:00:01"
        ],
        "Label": ["BENIGN", "BENIGN"]
    }).to_csv(path, index=False)

    inspect_dataset(path)

    output = capsys.readouterr().out

    assert "Timestamps hors periode CICIDS2017 : 1" in output

def test_minute_precision_timestamps(tmp_path, capsys):
    path = tmp_path / "friday_temporal.csv"

    pd.DataFrame({
        "Timestamp": [
            "7/7/2017 3:30",
            "7/7/2017 3:31",
            "7/7/2017 3:32"
        ],
        "Label": ["BENIGN", "DDoS", "DDoS"]
    }).to_csv(path, index=False)

    inspect_dataset(path)

    output = capsys.readouterr().out

    assert "Precision a la seconde : 0" in output
    assert "Precision a la minute : 3" in output
    assert "Timestamps valides : 3" in output
    assert "Timestamps invalides : 0" in output
    assert "Intervalle positif minimal (s) : 60.0" in output


def test_mixed_timestamp_formats(tmp_path, capsys):
    path = tmp_path / "mixed.csv"

    pd.DataFrame({
        "Timestamp": [
            "07/07/2017 03:30:15",
            "7/7/2017 3:31",
            "invalid-date",
            None
        ],
        "Label": [
            "BENIGN", "DDoS", "BENIGN", "BENIGN"
        ]
    }).to_csv(path, index=False)

    inspect_dataset(path)

    output = capsys.readouterr().out

    assert "Precision a la seconde : 1" in output
    assert "Precision a la minute : 1" in output
    assert "Timestamps valides : 2" in output
    assert "Timestamps invalides : 1" in output
    assert "Timestamps manquants : 1" in output