
import pandas as pd

from ml.compare_friday_versions import compare_versions


def create_datasets(tmp_path):

    original = pd.DataFrame({
        "Destination Port": [80, 443, 80],
        "Flow Duration": [1000, 2000, 3000],
        "Flow Packets/s": [10.0, 20.0, 5000.0],
        "Label": ["BENIGN", "BENIGN", "DDoS"]
    })

    temporal = original.copy()

    temporal["Timestamp"] = [
        "7/7/2017 3:30",
        "7/7/2017 3:31",
        "7/7/2017 3:32"
    ]

    temporal["Source IP"] = [
        "192.0.2.1",
        "192.0.2.2",
        "192.0.2.3"
    ]

    original_path = tmp_path / "original.csv"
    temporal_path = tmp_path / "temporal.csv"

    original.to_csv(original_path, index=False)
    temporal.to_csv(temporal_path, index=False)

    return original_path, temporal_path


def test_identical_common_columns(tmp_path, capsys):

    original, temporal = create_datasets(tmp_path)

    assert compare_versions(original, temporal) is True

    output = capsys.readouterr().out

    assert "Lignes identiques : 3" in output
    assert "Lignes differentes : 0" in output
    assert "DATASET_ALIGNMENT_OK" in output


def test_different_row_count(tmp_path, capsys):

    original, temporal = create_datasets(tmp_path)

    df = pd.read_csv(temporal)
    df.iloc[:2].to_csv(temporal, index=False)

    assert compare_versions(original, temporal) is False

    output = capsys.readouterr().out

    assert "DIFFERENT_ROW_COUNT" in output


def test_modified_feature(tmp_path, capsys):

    original, temporal = create_datasets(tmp_path)

    df = pd.read_csv(temporal)
    df.loc[0, "Flow Duration"] = 9999
    df.to_csv(temporal, index=False)

    assert compare_versions(original, temporal) is False

    output = capsys.readouterr().out

    assert "Lignes differentes : 1" in output
    assert "DATASET_ALIGNMENT_TO_REVIEW" in output


def test_modified_label(tmp_path, capsys):

    original, temporal = create_datasets(tmp_path)

    df = pd.read_csv(temporal)
    df.loc[0, "Label"] = "DDoS"
    df.to_csv(temporal, index=False)

    assert compare_versions(original, temporal) is False

    output = capsys.readouterr().out

    assert "Labels identiques ligne par ligne : False" in output


def test_missing_column(tmp_path, capsys):

    original, temporal = create_datasets(tmp_path)

    df = pd.read_csv(temporal)
    df = df.drop(columns=["Flow Duration"])
    df.to_csv(temporal, index=False)

    assert compare_versions(original, temporal) is False

    output = capsys.readouterr().out

    assert "DATASET_ALIGNMENT_TO_REVIEW" in output


def test_different_row_order(tmp_path):

    original, temporal = create_datasets(tmp_path)

    df = pd.read_csv(temporal)
    df = df.iloc[::-1].reset_index(drop=True)
    df.to_csv(temporal, index=False)

    assert compare_versions(original, temporal) is False
