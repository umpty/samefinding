import hashlib
import io
import os
import stat
import sys
from collections.abc import Iterable
from pathlib import Path
from typing import BinaryIO

SMALL_FILE_BYTES = 1 << 20
READ_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_CLOEXEC", 0)
)


class InputError(Exception):
    pass


class CountingReader(io.RawIOBase):
    def __init__(self, raw: BinaryIO, *, owned: bool) -> None:
        super().__init__()
        self._raw = raw
        self._owned = owned
        self.digest = hashlib.sha256()
        self.size = 0

    def readable(self) -> bool:
        return True

    def close(self) -> None:
        if self._owned:
            self._raw.close()
        super().close()

    def readinto(self, buffer: bytearray | memoryview) -> int:  # type: ignore[override]  # reason: the base class declares a narrower buffer type
        data = self._raw.read(len(buffer))
        buffer[: len(data)] = data
        self.digest.update(data)
        self.size += len(data)
        return len(data)


def _check_regular(fd: int, path: str, max_bytes: int) -> None:
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise InputError(f"{path} is not a regular file")
    if info.st_size > max_bytes:
        raise InputError(f"{path} is larger than the limit of {max_bytes} bytes (--max-file-mib)")


def open_input(path: str, max_bytes: int) -> tuple[CountingReader, io.BufferedReader]:
    if path == "-":
        counting = CountingReader(sys.stdin.buffer, owned=False)
        return counting, io.BufferedReader(counting, buffer_size=1 << 20)
    try:
        fd = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_CLOEXEC", 0),
        )
    except OSError as error:
        raise InputError(f"cannot open {path}: {error.strerror}") from error
    try:
        _check_regular(fd, path, max_bytes)
        handle = os.fdopen(fd, "rb", buffering=0)
    except BaseException:
        os.close(fd)
        raise
    counting = CountingReader(handle, owned=True)
    return counting, io.BufferedReader(counting, buffer_size=1 << 20)


def read_small(path: Path, limit: int = SMALL_FILE_BYTES) -> str:
    try:
        fd = os.open(
            path,
            os.O_RDONLY
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
            | getattr(os, "O_CLOEXEC", 0),
        )
    except OSError as error:
        raise InputError(f"cannot read {path}: {error.strerror}") from error
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise InputError(f"{path} is not a regular file")
        raw = handle.read(limit + 1)
    if len(raw) > limit:
        raise InputError(f"{path} is larger than {limit} bytes")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise InputError(f"{path} is not UTF-8 text") from error


def write_private(path: Path, chunks: Iterable[bytes], *, replace: bool) -> None:
    directory = path.parent
    temp = directory / f".{path.name}.{os.getpid()}.part"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(temp, flags, 0o600)
    except OSError as error:
        raise InputError(f"cannot create {path}: {error.strerror}") from error
    try:
        with os.fdopen(fd, "wb") as handle:
            for chunk in chunks:
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        if replace:
            try:
                temp.replace(path)
            except OSError as error:
                raise InputError(f"cannot replace {path}: {error.strerror}") from error
        else:
            try:
                os.link(temp, path)
            except FileExistsError as error:
                raise InputError(f"{path} exists already, use --replace to overwrite it") from error
            except OSError as error:
                raise InputError(f"cannot create {path}: {error.strerror}") from error
            finally:
                temp.unlink(missing_ok=True)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
