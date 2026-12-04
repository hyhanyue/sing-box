"""Private state shared by the subscription publisher and node agent."""

import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path


def core_dir():
    return Path(os.environ.get("SING_BOX_HOME", "/etc/sing-box"))


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.stat().st_mode & 0o077:
        path.chmod(0o700)
    return path


@contextmanager
def lock(path):
    with open(path, "a", opener=private_opener) as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        yield


def private_opener(path, flags):
    return os.open(path, flags, 0o600)


def write_json(path, value, original=None):
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".sub-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            if original:
                current = os.fstat(fd)
                if (current.st_uid, current.st_gid) != (original.st_uid, original.st_gid):
                    os.fchown(fd, original.st_uid, original.st_gid)
                # Managed inbound files contain every recipient's node credentials.
                os.fchmod(fd, original.st_mode & 0o600)
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(fd)
        os.replace(tmp, path)
        parent = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def read_json(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)
