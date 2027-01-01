import asyncio
import hashlib
from pathlib import Path

import pytest

from backend.security import upload_staging as staging
from backend.security.upload_policy import (
    UploadKind,
    UploadPolicy,
    UploadPolicyError,
    ValidatedUpload,
)


class FakeUpload:
    def __init__(self, filename, chunks):
        self.filename = filename
        self.chunks = iter(chunks)
        self.read_sizes = []

    async def read(self, size):
        self.read_sizes.append(size)

        value = next(self.chunks, b"")

        if isinstance(value, BaseException):
            raise value

        return value


@pytest.fixture
def small_policy(monkeypatch):
    original = staging.validate_upload

    def validate(filename, kind):
        result = original(filename, kind)

        return ValidatedUpload(
            filename=result.filename,
            extension=result.extension,
            policy=UploadPolicy(
                extensions=result.policy.extensions,
                max_bytes=8,
                chunk_size=4,
            ),
        )

    monkeypatch.setattr(
        staging,
        "validate_upload",
        validate,
    )


@pytest.mark.parametrize(
    "filename,kind,extension",
    [
        ("events.log", UploadKind.LEGACY_LOG, ".log"),
        ("events.log", UploadKind.LOG_ANALYSIS, ".log"),
        ("events.txt", UploadKind.LOG_ANALYSIS, ".txt"),
        ("events.csv", UploadKind.LOG_ANALYSIS, ".csv"),
        ("events.JSON", UploadKind.LOG_ANALYSIS, ".json"),
        ("dataset.CSV", UploadKind.ML_DATASET, ".csv"),
    ],
)
def test_valid_staging(
    tmp_path,
    small_policy,
    filename,
    kind,
    extension,
):
    upload = FakeUpload(filename, [b"abcd", b"ef"])

    result = asyncio.run(
        staging.stage_upload(upload, kind, tmp_path)
    )

    assert result.path.parent == tmp_path.resolve()
    assert result.path.name.startswith("soc-upload-")
    assert result.path.name != filename
    assert result.path.suffix == extension
    assert result.filename == filename
    assert result.extension == extension
    assert result.size_bytes == 6
    assert result.path.read_bytes() == b"abcdef"
    assert result.sha256 == hashlib.sha256(
        b"abcdef"
    ).hexdigest()
    assert upload.read_sizes == [4, 4, 4]

    result.cleanup()
    result.cleanup()

    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "filename",
    [
        "../events.log",
        "..\\events.log",
        "C:\\events.log",
        "events.exe",
        "",
        None,
        "CON.log",
        "events.log\x00",
    ],
)
def test_invalid_filename(tmp_path, filename):
    upload = FakeUpload(filename, [b"abcd"])

    with pytest.raises(UploadPolicyError) as error:
        asyncio.run(
            staging.stage_upload(
                upload,
                UploadKind.LOG_ANALYSIS,
                tmp_path,
            )
        )

    assert error.value.status_code == 400
    assert upload.read_sizes == []
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "chunks,status",
    [
        ([], 400),
        ([b""], 400),
        ([b"abcd", b"efgh", b"i"], 413),
        ([b"abcde"], 400),
        ([None], 400),
        (["text"], 400),
        ([bytearray(b"abcd")], 400),
        ([b"abcd", OSError("private path")], 500),
    ],
)
def test_rejected_upload_cleanup(
    tmp_path,
    small_policy,
    chunks,
    status,
):
    upload = FakeUpload("events.log", chunks)

    with pytest.raises(UploadPolicyError) as error:
        asyncio.run(
            staging.stage_upload(
                upload,
                UploadKind.LOG_ANALYSIS,
                tmp_path,
            )
        )

    assert error.value.status_code == status
    assert "private path" not in error.value.detail
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize(
    "chunks,size",
    [
        ([b"a"], 1),
        ([b"abcd", b"efg"], 7),
        ([b"abcd", b"efgh"], 8),
    ],
)
def test_size_boundaries(
    tmp_path,
    small_policy,
    chunks,
    size,
):
    result = asyncio.run(
        staging.stage_upload(
            FakeUpload("events.log", chunks),
            UploadKind.LOG_ANALYSIS,
            tmp_path,
        )
    )

    assert result.size_bytes == size
    assert result.path.stat().st_size == size

    result.cleanup()


def test_read_failure_cleanup(tmp_path, small_policy):
    upload = FakeUpload(
        "events.log",
        [b"abcd", RuntimeError("read failed")],
    )

    with pytest.raises(RuntimeError, match="read failed"):
        asyncio.run(
            staging.stage_upload(
                upload,
                UploadKind.LOG_ANALYSIS,
                tmp_path,
            )
        )

    assert list(tmp_path.iterdir()) == []


def test_cancellation_cleanup(tmp_path, small_policy):
    upload = FakeUpload(
        "events.log",
        [b"abcd", asyncio.CancelledError()],
    )

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(
            staging.stage_upload(
                upload,
                UploadKind.LOG_ANALYSIS,
                tmp_path,
            )
        )

    assert list(tmp_path.iterdir()) == []


def test_real_task_cancellation(tmp_path, small_policy):
    async def run():
        started = asyncio.Event()

        class BlockingUpload:
            filename = "events.log"

            def __init__(self):
                self.calls = 0

            async def read(self, size):
                self.calls += 1

                if self.calls == 1:
                    return b"abcd"

                started.set()

                await asyncio.Event().wait()

        task = asyncio.create_task(
            staging.stage_upload(
                BlockingUpload(),
                UploadKind.LOG_ANALYSIS,
                tmp_path,
            )
        )

        await asyncio.wait_for(started.wait(), timeout=5)

        task.cancel()

        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())

    assert list(tmp_path.iterdir()) == []


def test_unique_files(tmp_path, small_policy):
    async def run():
        first, second = await asyncio.gather(
            staging.stage_upload(
                FakeUpload("events.log", [b"one"]),
                UploadKind.LOG_ANALYSIS,
                tmp_path,
            ),
            staging.stage_upload(
                FakeUpload("events.log", [b"two"]),
                UploadKind.LOG_ANALYSIS,
                tmp_path,
            ),
        )

        assert first.path != second.path
        assert first.path.read_bytes() == b"one"
        assert second.path.read_bytes() == b"two"

        first.cleanup()
        second.cleanup()

    asyncio.run(run())


def test_existing_file_preserved(tmp_path, small_policy):
    existing = tmp_path / "events.log"
    existing.write_bytes(b"original")

    result = asyncio.run(
        staging.stage_upload(
            FakeUpload("events.log", [b"new"]),
            UploadKind.LOG_ANALYSIS,
            tmp_path,
        )
    )

    assert existing.read_bytes() == b"original"
    assert result.path != existing

    result.cleanup()

    assert existing.read_bytes() == b"original"


def test_directory_creation(tmp_path, small_policy):
    directory = tmp_path / "nested" / "uploads"

    result = asyncio.run(
        staging.stage_upload(
            FakeUpload("events.log", [b"data"]),
            UploadKind.LOG_ANALYSIS,
            directory,
        )
    )

    assert directory.is_dir()
    assert result.path.parent == directory.resolve()

    result.cleanup()


def test_invalid_directory(tmp_path):
    directory = tmp_path / "not-directory"
    directory.write_bytes(b"original")

    with pytest.raises(UploadPolicyError) as error:
        asyncio.run(
            staging.stage_upload(
                FakeUpload("events.log", [b"data"]),
                UploadKind.LOG_ANALYSIS,
                directory,
            )
        )

    assert error.value.status_code == 500
    assert directory.read_bytes() == b"original"


def test_symlink_directory_rejected(
    tmp_path,
    monkeypatch,
):
    directory = tmp_path / "uploads"
    directory.mkdir()

    original = Path.is_symlink

    def is_symlink(path):
        if path == directory:
            return True

        return original(path)

    monkeypatch.setattr(Path, "is_symlink", is_symlink)

    with pytest.raises(UploadPolicyError) as error:
        asyncio.run(
            staging.stage_upload(
                FakeUpload("events.log", [b"data"]),
                UploadKind.LOG_ANALYSIS,
                directory,
            )
        )

    assert error.value.status_code == 500
    assert list(directory.iterdir()) == []


def test_managed_success(tmp_path, small_policy):
    async def run():
        async with staging.managed_upload(
            FakeUpload("events.log", [b"data"]),
            UploadKind.LOG_ANALYSIS,
            tmp_path,
        ) as result:
            assert result.path.exists()

        assert not result.path.exists()

    asyncio.run(run())


def test_managed_processing_failure(
    tmp_path,
    small_policy,
):
    async def run():
        async with staging.managed_upload(
            FakeUpload("events.log", [b"data"]),
            UploadKind.LOG_ANALYSIS,
            tmp_path,
        ):
            raise RuntimeError("processing failed")

    with pytest.raises(RuntimeError, match="processing failed"):
        asyncio.run(run())

    assert list(tmp_path.iterdir()) == []


def test_managed_processing_cancellation(
    tmp_path,
    small_policy,
):
    async def run():
        async with staging.managed_upload(
            FakeUpload("events.log", [b"data"]),
            UploadKind.LOG_ANALYSIS,
            tmp_path,
        ):
            raise asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        asyncio.run(run())

    assert list(tmp_path.iterdir()) == []


def test_cleanup_failure_is_reported(
    tmp_path,
    small_policy,
    monkeypatch,
    caplog,
):
    original = Path.unlink

    def reject(path, *args, **kwargs):
        if path.name.startswith("soc-upload-"):
            raise PermissionError("private path")

        return original(path, *args, **kwargs)

    async def run():
        async with staging.managed_upload(
            FakeUpload("events.log", [b"data"]),
            UploadKind.LOG_ANALYSIS,
            tmp_path,
        ):
            monkeypatch.setattr(Path, "unlink", reject)

    try:
        with pytest.raises(UploadPolicyError) as error:
            asyncio.run(run())

        assert error.value.status_code == 500
        assert error.value.detail == "Upload cleanup failed."
        assert "private path" not in caplog.text

    finally:
        monkeypatch.setattr(Path, "unlink", original)

        for path in tmp_path.iterdir():
            path.unlink()


def test_failed_cleanup_preserves_original_error(
    tmp_path,
    small_policy,
    monkeypatch,
    caplog,
):
    original = Path.unlink

    def reject(path, *args, **kwargs):
        if path.name.startswith("soc-upload-"):
            raise PermissionError("private path")

        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "unlink", reject)

    try:
        with pytest.raises(RuntimeError, match="original failure"):
            asyncio.run(
                staging.stage_upload(
                    FakeUpload(
                        "events.log",
                        [
                            b"abcd",
                            RuntimeError("original failure"),
                        ],
                    ),
                    UploadKind.LOG_ANALYSIS,
                    tmp_path,
                )
            )

        assert "incomplete staged upload" in caplog.text
        assert "private path" not in caplog.text

    finally:
        monkeypatch.setattr(Path, "unlink", original)

        for path in tmp_path.iterdir():
            path.unlink()