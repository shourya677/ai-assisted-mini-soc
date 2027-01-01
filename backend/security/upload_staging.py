"""Bounded upload staging with explicit file ownership."""

from contextlib import asynccontextmanager
from dataclasses import dataclass
import hashlib
import logging
import os
from pathlib import Path
import tempfile
from typing import AsyncIterator, Protocol

from backend.security.upload_policy import (
    UploadKind,
    UploadPolicyError,
    validate_upload,
    validate_upload_size,
)


logger = logging.getLogger(__name__)


class AsyncUpload(Protocol):
    filename: str | None

    async def read(self, size: int) -> bytes:
        ...


@dataclass(frozen=True, slots=True)
class StagedUpload:
    path: Path
    filename: str
    extension: str
    size_bytes: int
    sha256: str

    def cleanup(self) -> None:
        """Remove the staged file; repeated cleanup is safe."""
        self.path.unlink(missing_ok=True)


def _prepare_directory(directory: Path) -> Path:
    directory = Path(directory)

    if directory.is_symlink():
        raise UploadPolicyError(
            500, "Upload storage is unavailable."
        )

    directory.mkdir(
        parents=True,
        exist_ok=True,
        mode=0o700,
    )

    if directory.is_symlink() or not directory.is_dir():
        raise UploadPolicyError(
            500, "Upload storage is unavailable."
        )

    return directory.resolve(strict=True)


def _cleanup_after_failure(path: Path) -> None:
    try:
        path.unlink(missing_ok=True)
    except OSError:
        logger.error(
            "Failed to remove an incomplete staged upload."
        )


async def stage_upload(
    upload: AsyncUpload,
    kind: UploadKind,
    directory: Path,
) -> StagedUpload:
    """Stage an upload without using its filename as a path.

    The directory must be controlled by the application.
    The caller retains ownership of the incoming upload.
    The returned file belongs to the caller until cleanup.
    """

    validated = validate_upload(upload.filename, kind)
    policy = validated.policy

    path = None
    descriptor = None

    try:
        directory = _prepare_directory(directory)

        descriptor, raw_path = tempfile.mkstemp(
            prefix="soc-upload-",
            suffix=validated.extension,
            dir=directory,
        )

        path = Path(raw_path)

        digest = hashlib.sha256()
        total = 0

        stream = os.fdopen(descriptor, "wb")
        descriptor = None

        with stream:
            while True:
                chunk = await upload.read(policy.chunk_size)

                if not isinstance(chunk, bytes):
                    raise UploadPolicyError(
                        400, "Invalid upload content."
                    )

                if len(chunk) > policy.chunk_size:
                    raise UploadPolicyError(
                        400, "Invalid upload stream."
                    )

                if not chunk:
                    break

                next_total = total + len(chunk)

                validate_upload_size(
                    next_total,
                    policy,
                )

                stream.write(chunk)
                digest.update(chunk)

                total = next_total

            validate_upload_size(
                total,
                policy,
                final=True,
            )

        return StagedUpload(
            path=path,
            filename=validated.filename,
            extension=validated.extension,
            size_bytes=total,
            sha256=digest.hexdigest(),
        )

    except BaseException as error:
        if descriptor is not None:
            try:
                os.close(descriptor)
            except OSError:
                logger.error(
                    "Failed to close an upload descriptor."
                )

        if path is not None:
            _cleanup_after_failure(path)

        if isinstance(error, OSError):
            raise UploadPolicyError(
                500, "Upload storage is unavailable."
            ) from None

        raise


@asynccontextmanager
async def managed_upload(
    upload: AsyncUpload,
    kind: UploadKind,
    directory: Path,
) -> AsyncIterator[StagedUpload]:
    """Stage a file and clean it up when processing ends."""

    staged = await stage_upload(
        upload,
        kind,
        directory,
    )

    try:
        yield staged
    except BaseException:
        _cleanup_after_failure(staged.path)
        raise
    else:
        try:
            staged.cleanup()
        except OSError:
            logger.error(
                "Failed to remove a completed staged upload."
            )
            raise UploadPolicyError(
                500, "Upload cleanup failed."
            ) from None