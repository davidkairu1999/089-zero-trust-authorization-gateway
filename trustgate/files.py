"""Scoped private regular files; no credentials in returned values."""

import os
import stat
from pathlib import Path

from .models import GateError, fingerprint


def safe_path(path, *, directory=False, exists=True):
    path = Path(path).absolute()
    root = Path.cwd().resolve()
    if path.resolve() != path or not path.is_relative_to(root) or not path.parent.is_dir():
        raise GateError("unsafe_path", 422)
    if path.exists():
        info = path.stat()
        valid = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
        if not valid or (not directory and (info.st_nlink != 1 or info.st_size > 8192)):
            raise GateError("unsafe_path", 422)
    elif exists:
        raise GateError("file_missing", 503)
    return path


def read_private(path, limit=8192):
    path = safe_path(path)
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_mode & 0o077
            or info.st_size > limit
        ):
            raise GateError("unsafe_private_file", 503)
        data = os.read(fd, limit + 1)
        if len(data) > limit:
            raise GateError("unsafe_private_file", 503)
        return data
    except OSError as error:
        raise GateError("file_unavailable", 503) from error
    finally:
        if fd is not None:
            os.close(fd)


def write_private(path, data):
    path = safe_path(path, exists=False)
    if type(data) is not bytes or len(data) > 8192:
        raise GateError("invalid_private_data", 422)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        return {"sha256": fingerprint(data), "bytes": len(data)}
    except OSError as error:
        raise GateError("private_output_unavailable", 503) from error
