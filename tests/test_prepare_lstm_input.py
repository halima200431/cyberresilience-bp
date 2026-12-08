
import numpy as np
import pandas as pd
import pytest

from ml.prepare_lstm_input import (
    prepare_windows,
    build_sequences,
    FEATURE_COLUMNS,
)


@pytest.fixture
def sample_dataset(tmp_path):

    df = pd.DataFrame({
        "Timestamp": [
            "7/7/2017 3:30",
            "7/7/2017 3:30",
            "7/7/2017 3:31",
            "7/7/2017 3:32",
            "7/7/2017 3:33",
            "7/7/2017 3:34",
        ],

        "Source IP": [
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "192.0.2.3",
        ],

        "Destination Port": [80, 443, 80, 80, 443, 80],
        "Total Fwd Packets": [10, 20, 30, 40, 50, 60],
        "Total Backward Packets": [5, 10, 15, 20, 25, 30],
        "Total Length of Fwd Packets": [100] * 6,
        "Total Length of Bwd Packets": [50] * 6,
        "Flow Packets/s": [10.0] * 6,
        "Flow Bytes/s": [100.0] * 6,
        "Flow Duration": [1000] * 6,

        "Label": [
            "BENIGN",
            "DDoS",
            "DDoS",
            "BENIGN",
            "BENIGN",
            "BENIGN",
        ]
    })

    path = tmp_path / "sample.csv"

    df.to_csv(path, index=False)

    return path


def test_window_aggregation(sample_dataset):

    windows = prepare_windows(sample_dataset)

    assert len(windows) == 5
    assert windows["flow_count"].sum() == 6

    assert windows.iloc[0]["flow_count"] == 2
    assert windows.iloc[0]["total_fwd_packets"] == 30
    assert windows.iloc[0]["unique_source_ips"] == 2
    assert windows.iloc[0]["label"] == 1


def test_sequence_dimensions(sample_dataset):

    windows = prepare_windows(sample_dataset)

    X, y = build_sequences(
        windows, sequence_length=3
    )

    assert X.shape == (3, 3, 10)
    assert y.shape == (3,)
    assert X.dtype == np.float32
    assert y.dtype == np.int64


def test_sequence_labels(sample_dataset):

    windows = prepare_windows(sample_dataset)

    X, y = build_sequences(
        windows, sequence_length=2
    )

    expected = windows["label"].to_numpy()[1:]

    assert np.array_equal(y, expected)

    assert y.tolist() == [1, 0, 0, 0]


def test_no_label_leakage(sample_dataset):

    windows = prepare_windows(sample_dataset)

    X, y = build_sequences(
        windows, sequence_length=2
    )

    assert "label" not in FEATURE_COLUMNS
    assert "Label" not in FEATURE_COLUMNS
    assert "is_attack" not in FEATURE_COLUMNS

    expected = windows[
        FEATURE_COLUMNS
    ].iloc[:2].to_numpy(dtype=np.float32)

    assert np.array_equal(X[0], expected)


def test_chronological_order(sample_dataset):

    df = pd.read_csv(sample_dataset)

    df = df.iloc[::-1].reset_index(drop=True)

    df.to_csv(sample_dataset, index=False)

    windows = prepare_windows(sample_dataset)

    assert windows.index.is_monotonic_increasing

    X, y = build_sequences(
        windows, sequence_length=3
    )

    expected = windows[
        FEATURE_COLUMNS
    ].iloc[:3].to_numpy(dtype=np.float32)

    assert np.array_equal(X[0], expected)


def test_invalid_numeric_values(sample_dataset):

    df = pd.read_csv(sample_dataset)

    df.loc[0, "Flow Packets/s"] = np.inf
    df.loc[0, "Flow Bytes/s"] = np.inf

    df.to_csv(sample_dataset, index=False)

    windows = prepare_windows(sample_dataset)

    X, y = build_sequences(
        windows, sequence_length=3
    )

    assert np.isfinite(X).all()
    assert windows["flow_count"].sum() == 6
    assert windows.iloc[0]["mean_packets_per_sec"] == 10.0


def test_missing_temporal_window(sample_dataset):

    df = pd.read_csv(sample_dataset)

    df = df[df["Timestamp"] != "7/7/2017 3:32"]

    df.to_csv(sample_dataset, index=False)

    with pytest.raises(
        ValueError,
        match="Fenetres temporelles non consecutives"
    ):
        prepare_windows(sample_dataset)


def test_invalid_sequence_length(sample_dataset):

    windows = prepare_windows(sample_dataset)

    with pytest.raises(ValueError):
        build_sequences(windows, sequence_length=0)

    with pytest.raises(ValueError):
        build_sequences(windows, sequence_length=10)
