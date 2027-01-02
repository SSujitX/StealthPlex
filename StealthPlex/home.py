"""The folder where StealthPlex keeps what it needs again, and a lock for the files in it."""

from __future__ import annotations

import os
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from pathlib import Path

_GUARD = threading.Lock()
_THREADS: dict[Path, threading.Lock] = {}


def stealthplex_home() -> Path:
    """Return StealthPlex state directory, honoring STEALTHPLEX_HOME."""
    override = os.environ.get("STEALTHPLEX_HOME", "").strip()
    if override:
        return Path(override).expanduser().absolute()
    return Path.home() / ".stealthplex"


def _switch(descriptor: int, *, lock: bool) -> None:
    """Lock or free an open file for this process; raise OSError if another one has it."""
    if sys.platform == "win32":
        import msvcrt

        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt.locking(descriptor, msvcrt.LK_NBLCK if lock else msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB if lock else fcntl.LOCK_UN)


@contextmanager
def file_lock(path: Path, wait: Callable[[], None]) -> Iterator[None]:
    """Hold a lock against threads and other processes; ``wait`` pauses or raises meanwhile.

    The system frees the lock when a process dies, so the file may stay.
    """
    with _GUARD:
        threads = _THREADS.setdefault(path.resolve(strict=False), threading.Lock())
    while not threads.acquire(blocking=False):
        wait()
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            while True:
                try:
                    _switch(descriptor, lock=True)
                    break
                except OSError as exc:
                    if not isinstance(exc, (BlockingIOError, PermissionError)):
                        raise
                wait()
            try:
                yield
            finally:
                with suppress(OSError):
                    _switch(descriptor, lock=False)
        finally:
            os.close(descriptor)
    finally:
        threads.release()
