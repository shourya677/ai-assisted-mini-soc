import pandas as pd
import pytest

from backend.ml.preprocessing import preprocess_authentication_data
from backend.ml.feature_engineering import build_authentication_features
from backend.ml.streaming_feature_engineering import (
    iter_streaming_authentication_features,
)


def create_authentication_data():
    return pd.DataFrame([
        ["10", "U1", "U2", "C1", "C2", "Kerberos", "Network", "LogOn", "Fail"],
        ["20", "U1", "U3", "C1", "C3", "NTLM", "Network", "LogOn", "Success"],
        ["299", "U1", "U4", "C1", "C4", "Kerberos", "Service", "LogOn", "Fail"],
        ["300", "U1", "U2", "C1", "C2", "Kerberos", "Network", "LogOn", "Success"],
        ["310", "U1", "U3", "C1", "C3", "NTLM", "Network", "LogOn", "Fail"],
        ["450", "U2", "U4", "C2", "C4", "Kerberos", "Service", "LogOn", "Success"],
        ["599", "U1", "U2", "C1", "C2", "Kerberos", "Network", "LogOn", "Success"],
        ["600", "U1", "U3", "C1", "C3", "NTLM", "Network", "LogOn", "Fail"],
        ["601", "U2", "U4", "C2", "C4", "Kerberos", "Service", "LogOn", "Success"],
    ], columns=[
        "time",
        "source_user",
        "destination_user",
        "source_computer",
        "destination_computer",
        "authentication_type",
        "logon_type",
        "orientation",
        "success",
    ])


def normalize_features(dataframe):
    return (
        dataframe
        .sort_values(["window_start", "source_user", "source_computer"])
        .reset_index(drop=True)
    )


def test_streaming_features_match_normal_features(tmp_path):
    data = create_authentication_data()

    dataset_path = tmp_path / "auth_test.txt"
    data.to_csv(dataset_path, index=False, header=False)

    cleaned = preprocess_authentication_data(data)

    expected = build_authentication_features(
        cleaned,
        window_seconds=300,
    )

    batches = list(
        iter_streaming_authentication_features(
            str(dataset_path),
            chunksize=3,
            window_seconds=300,
        )
    )

    actual = pd.concat(batches, ignore_index=True)

    pd.testing.assert_frame_equal(
        normalize_features(actual),
        normalize_features(expected),
        check_dtype=False,
    )


def test_streaming_combines_windows_across_chunk_boundaries(tmp_path):
    data = create_authentication_data()

    dataset_path = tmp_path / "auth_boundary_test.txt"
    data.to_csv(dataset_path, index=False, header=False)

    batches = list(
        iter_streaming_authentication_features(
            str(dataset_path),
            chunksize=3,
            window_seconds=300,
        )
    )

    actual = pd.concat(batches, ignore_index=True)

    window_zero = actual[actual["window_start"] == 0]

    # Three records from window zero must be combined.
    assert len(window_zero) == 1
    assert window_zero.iloc[0]["total_attempts"] == 3
    assert window_zero.iloc[0]["failed_attempts"] == 2
    assert window_zero.iloc[0]["successful_attempts"] == 1


def test_streaming_rejects_internal_timestamp_disorder(tmp_path):
    data = create_authentication_data()

    data.loc[0, "time"] = "20"
    data.loc[1, "time"] = "10"

    dataset_path = tmp_path / "auth_disorder_test.txt"
    data.to_csv(dataset_path, index=False, header=False)

    with pytest.raises(ValueError, match="chronologically sorted"):
        list(
            iter_streaming_authentication_features(
                str(dataset_path),
                chunksize=3,
            )
        )


def test_streaming_rejects_timestamp_disorder_between_chunks(tmp_path):
    data = create_authentication_data()

    # First chunk ends at timestamp 20.
    # Second chunk starts at timestamp 15.
    data.loc[3, "time"] = "15"

    dataset_path = tmp_path / "auth_boundary_disorder_test.txt"
    data.to_csv(dataset_path, index=False, header=False)

    with pytest.raises(ValueError, match="moved backwards"):
        list(
            iter_streaming_authentication_features(
                str(dataset_path),
                chunksize=3,
            )
        )


def test_streaming_rejects_invalid_chunksize(tmp_path):
    data = create_authentication_data()

    dataset_path = tmp_path / "auth_invalid_chunksize.txt"
    data.to_csv(dataset_path, index=False, header=False)

    with pytest.raises(ValueError, match="chunksize"):
        list(
            iter_streaming_authentication_features(
                str(dataset_path),
                chunksize=0,
            )
        )


def test_streaming_rejects_invalid_window_size(tmp_path):
    data = create_authentication_data()

    dataset_path = tmp_path / "auth_invalid_window.txt"
    data.to_csv(dataset_path, index=False, header=False)

    with pytest.raises(ValueError, match="window_seconds"):
        list(
            iter_streaming_authentication_features(
                str(dataset_path),
                window_seconds=0,
            )
        )
