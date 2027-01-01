from dataclasses import FrozenInstanceError

import pytest

from backend.security.upload_policy import (
    GIB,
    MIB,
    MAX_FILENAME_BYTES,
    UPLOAD_CHUNK_SIZE,
    UploadKind,
    UploadPolicyError,
    get_upload_policy,
    validate_filename,
    validate_upload,
    validate_upload_size,
)


@pytest.mark.parametrize(
    "kind, extensions, limit",
    [
        (
            UploadKind.LEGACY_LOG,
            {".log"},
            100 * MIB,
        ),
        (
            UploadKind.LOG_ANALYSIS,
            {".log", ".txt", ".csv", ".json"},
            100 * MIB,
        ),
        (
            UploadKind.ML_DATASET,
            {".csv"},
            GIB,
        ),
    ],
)
def test_policy_configuration(kind, extensions, limit):
    policy = get_upload_policy(kind)

    assert policy.extensions == extensions
    assert policy.max_bytes == limit
    assert policy.chunk_size == UPLOAD_CHUNK_SIZE


@pytest.mark.parametrize(
    "filename, kind, extension",
    [
        ("security.log", UploadKind.LEGACY_LOG, ".log"),
        ("security.LOG", UploadKind.LEGACY_LOG, ".log"),
        ("events.log", UploadKind.LOG_ANALYSIS, ".log"),
        ("events.txt", UploadKind.LOG_ANALYSIS, ".txt"),
        ("events.csv", UploadKind.LOG_ANALYSIS, ".csv"),
        ("events.json", UploadKind.LOG_ANALYSIS, ".json"),
        ("events.JSON", UploadKind.LOG_ANALYSIS, ".json"),
        ("auth.csv", UploadKind.ML_DATASET, ".csv"),
        ("auth.CSV", UploadKind.ML_DATASET, ".csv"),
        ("auth data.csv", UploadKind.ML_DATASET, ".csv"),
    ],
)
def test_valid_upload(filename, kind, extension):
    result = validate_upload(filename, kind)

    assert result.filename == filename
    assert result.extension == extension


@pytest.mark.parametrize(
    "filename",
    [
        None,
        "",
        123,
        ".",
        "..",
        ".hidden.log",
        "../security.log",
        "..\\security.log",
        "/tmp/security.log",
        "C:\\security.log",
        "folder/security.log",
        "folder\\security.log",
        "security.log:stream",
        "security.log\x00",
        "security\n.log",
        "security\r.log",
        "security\t.log",
        "security\x7f.log",
        "security\u202e.log",
        "security\ud800.log",
        "security?.log",
        "security*.log",
        "security<.log",
        "security>.log",
        'security".log',
        "security|.log",
        " security.log",
        "security.log ",
        "security.log.",
        "CON.log",
        "con.log",
        "NUL.csv",
        "AUX.txt",
        "PRN.json",
        "COM1.log",
        "LPT9.csv",
        "COM¹.log",
        "LPT².csv",
        "CON .log",
        "CONIN$.log",
        "CONOUT$.log",
        "a" * 252 + ".log",
        "é" * 126 + ".log",
    ],
)
def test_invalid_filename(filename):
    with pytest.raises(UploadPolicyError) as error:
        validate_filename(filename)

    assert error.value.status_code == 400


@pytest.mark.parametrize(
    "filename",
    [
        "security.log",
        "security events.log",
        "events-2026_12_30.json",
        "auth.v2.csv",
        "सुरक्षा.log",
        "évents.log",
        "COM10.log",
        "a" * 251 + ".log",
    ],
)
def test_valid_filename(filename):
    assert validate_filename(filename) == filename
    assert len(filename.encode("utf-8")) <= MAX_FILENAME_BYTES


@pytest.mark.parametrize(
    "filename, kind",
    [
        ("file.exe", UploadKind.LOG_ANALYSIS),
        ("file.zip", UploadKind.LOG_ANALYSIS),
        ("file.pdf", UploadKind.LOG_ANALYSIS),
        ("file.log.exe", UploadKind.LOG_ANALYSIS),
        ("file", UploadKind.LOG_ANALYSIS),
        ("file.csv", UploadKind.LEGACY_LOG),
        ("file.txt", UploadKind.LEGACY_LOG),
        ("file.json", UploadKind.ML_DATASET),
        ("file.log", UploadKind.ML_DATASET),
        ("file.xlsx", UploadKind.ML_DATASET),
    ],
)
def test_unsupported_extension(filename, kind):
    with pytest.raises(UploadPolicyError) as error:
        validate_upload(filename, kind)

    assert error.value.status_code == 400


@pytest.mark.parametrize("kind", list(UploadKind))
def test_size_boundaries(kind):
    policy = get_upload_policy(kind)

    validate_upload_size(0, policy)
    validate_upload_size(1, policy, final=True)
    validate_upload_size(
        policy.max_bytes - 1,
        policy,
        final=True,
    )
    validate_upload_size(
        policy.max_bytes,
        policy,
        final=True,
    )

    with pytest.raises(UploadPolicyError) as error:
        validate_upload_size(
            policy.max_bytes + 1,
            policy,
        )

    assert error.value.status_code == 413


@pytest.mark.parametrize("kind", list(UploadKind))
def test_empty_final_upload(kind):
    with pytest.raises(UploadPolicyError) as error:
        validate_upload_size(
            0,
            get_upload_policy(kind),
            final=True,
        )

    assert error.value.status_code == 400


@pytest.mark.parametrize(
    "size",
    [-1, True, False, 1.5, "100", None],
)
def test_invalid_size(size):
    with pytest.raises(UploadPolicyError) as error:
        validate_upload_size(
            size,
            get_upload_policy(UploadKind.LOG_ANALYSIS),
        )

    assert error.value.status_code == 400


@pytest.mark.parametrize(
    "kind",
    [None, "", "log_analysis", "unknown", 1],
)
def test_unknown_policy(kind):
    with pytest.raises(ValueError):
        get_upload_policy(kind)


def test_policy_is_immutable():
    policy = get_upload_policy(UploadKind.LOG_ANALYSIS)

    with pytest.raises(FrozenInstanceError):
        policy.max_bytes = 1

    assert isinstance(policy.extensions, frozenset)


def test_validated_upload_is_immutable():
    result = validate_upload(
        "events.log",
        UploadKind.LOG_ANALYSIS,
    )

    with pytest.raises(FrozenInstanceError):
        result.filename = "other.log"