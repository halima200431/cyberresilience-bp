
import pandas as pd
import pytest

from splunk.prepare_splunk_data import prepare_splunk_data


def create_sample():
    return pd.DataFrame({
        " Destination Port": [80, 443, 80, 53, 80],
        " Flow Duration": [1000, 2000, 3000, 4000, 5000],
        " Flow Packets/s": [10, 20, 5000, 15, float("inf")],
        " Flow Bytes/s": [100, 200, 50000, 150, 100],
        " Total Fwd Packets": [5, 10, 500, 8, 10],
        " Total Backward Packets": [3, 5, 10, 4, 5],
        " Label": ["BENIGN", "BENIGN", "DDoS", "Bot", "DDoS"],
    })


def test_prepare_splunk_data(tmp_path):
    input_file = tmp_path / "sample.csv"
    output_file = tmp_path / "splunk_events.csv"

    create_sample().to_csv(input_file, index=False)

    result = prepare_splunk_data(
        input_file,
        output_file
    )

    assert output_file.exists()
    assert len(result) == 3

    assert set(result["label"]) == {"BENIGN", "DDoS"}

    assert "destination_port" in result.columns
    assert "flow_packets_per_sec" in result.columns

    assert result["simulation"].all()
    assert result["source_row"].tolist() == [1, 2, 3]


def test_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        prepare_splunk_data(
            tmp_path / "missing.csv",
            tmp_path / "output.csv"
        )


def test_missing_columns(tmp_path):
    input_file = tmp_path / "invalid.csv"

    pd.DataFrame({
        "Label": ["BENIGN"]
    }).to_csv(input_file, index=False)

    with pytest.raises(ValueError, match="Colonnes manquantes"):
        prepare_splunk_data(
            input_file,
            tmp_path / "output.csv"
        )


def test_reproducible_sampling(tmp_path):
    input_file = tmp_path / "sample.csv"
    create_sample().to_csv(input_file, index=False)

    first = prepare_splunk_data(
        input_file,
        tmp_path / "first.csv",
        max_rows=2
    )

    second = prepare_splunk_data(
        input_file,
        tmp_path / "second.csv",
        max_rows=2
    )

    assert len(first) == 2

    pd.testing.assert_frame_equal(first, second)

