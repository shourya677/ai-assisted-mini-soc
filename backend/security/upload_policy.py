"""Centralized, side-effect-free upload security policy."""

from dataclasses import dataclass
from enum import Enum
from pathlib import PurePosixPath
import unicodedata


MIB = 1024 * 1024
GIB = 1024 * MIB

LOG_UPLOAD_MAX_BYTES = 100 * MIB
ML_UPLOAD_MAX_BYTES = GIB
UPLOAD_CHUNK_SIZE = MIB
MAX_FILENAME_BYTES = 255


class UploadKind(str, Enum):
    LEGACY_LOG = "legacy_log"
    LOG_ANALYSIS = "log_analysis"
    ML_DATASET = "ml_dataset"


class UploadPolicyError(ValueError):
    """Safe upload validation error."""

    def __init__(self, status_code: int, detail: str):
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail


@dataclass(frozen=True, slots=True)
class UploadPolicy:
    extensions: frozenset[str]
    max_bytes: int
    chunk_size: int = UPLOAD_CHUNK_SIZE


@dataclass(frozen=True, slots=True)
class ValidatedUpload:
    filename: str
    extension: str
    policy: UploadPolicy


_LEGACY_POLICY = UploadPolicy(
    extensions=frozenset({".log"}),
    max_bytes=LOG_UPLOAD_MAX_BYTES,
)

_LOG_POLICY = UploadPolicy(
    extensions=frozenset({
        ".log",
        ".txt",
        ".csv",
        ".json",
    }),
    max_bytes=LOG_UPLOAD_MAX_BYTES,
)

_ML_POLICY = UploadPolicy(
    extensions=frozenset({".csv"}),
    max_bytes=ML_UPLOAD_MAX_BYTES,
)

_WINDOWS_RESERVED_NAMES = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        "CONIN$",
        "CONOUT$",
    }
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
    | {"COM¹", "COM²", "COM³"}
    | {"LPT¹", "LPT²", "LPT³"}
)

_FORBIDDEN_CHARACTERS = frozenset(
    '<>:"/\\|?*'
)


def get_upload_policy(kind: UploadKind) -> UploadPolicy:
    if kind is UploadKind.LEGACY_LOG:
        return _LEGACY_POLICY

    if kind is UploadKind.LOG_ANALYSIS:
        return _LOG_POLICY

    if kind is UploadKind.ML_DATASET:
        return _ML_POLICY

    raise ValueError("Unknown upload policy.")


def validate_filename(filename: str | None) -> str:
    if not isinstance(filename, str) or not filename:
        raise UploadPolicyError(
            400, "A valid filename is required."
        )

    if filename != filename.strip():
        raise UploadPolicyError(
            400, "Invalid filename."
        )

    if filename.startswith(".") or filename.endswith("."):
        raise UploadPolicyError(
            400, "Invalid filename."
        )

    if any(
        character in _FORBIDDEN_CHARACTERS
        or unicodedata.category(character).startswith("C")
        for character in filename
    ):
        raise UploadPolicyError(
            400, "Invalid filename."
        )

    try:
        encoded = filename.encode("utf-8")
    except UnicodeError:
        raise UploadPolicyError(
            400, "Invalid filename."
        ) from None

    if len(encoded) > MAX_FILENAME_BYTES:
        raise UploadPolicyError(
            400, "Filename is too long."
        )

    first_component = (
        filename.split(".", 1)[0]
        .rstrip(" ")
        .upper()
    )

    if first_component in _WINDOWS_RESERVED_NAMES:
        raise UploadPolicyError(
            400, "Invalid filename."
        )

    return filename


def validate_upload(
    filename: str | None,
    kind: UploadKind,
) -> ValidatedUpload:
    policy = get_upload_policy(kind)
    safe_name = validate_filename(filename)

    extension = PurePosixPath(
        safe_name
    ).suffix.lower()

    if extension not in policy.extensions:
        raise UploadPolicyError(
            400, "Unsupported file extension."
        )

    return ValidatedUpload(
        filename=safe_name,
        extension=extension,
        policy=policy,
    )


def validate_upload_size(
    size: int,
    policy: UploadPolicy,
    *,
    final: bool = False,
) -> None:
    if type(size) is not int or size < 0:
        raise UploadPolicyError(
            400, "Invalid upload size."
        )

    if size > policy.max_bytes:
        raise UploadPolicyError(
            413, "File exceeds the upload size limit."
        )

    if final and size == 0:
        raise UploadPolicyError(
            400, "Uploaded file is empty."
        )