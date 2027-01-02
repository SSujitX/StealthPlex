"""Shared subprocess runner and process-tree cleanup for browser worker engines."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from pathlib import Path
from typing import Any

from StealthPlex.exceptions import FetchError
from StealthPlex.network import redact

RESULT_PREFIX = "STEALTHPLEX_RESULT "
# What a browser may take to close and hand over its page after its time is up.
STOP_TIME = 5.0
_CREATE_SUSPENDED = 0x4
# Set by the async client: ends the browser of a task that was cancelled.
STOP: ContextVar[threading.Event | None] = ContextVar("STOP", default=None)


class _WindowsJob:
    """Windows job object: holds a worker with all it starts, and ends them together."""

    def __init__(self) -> None:
        """Make an empty job; Windows also ends it when this program itself is killed."""
        import ctypes
        from ctypes import wintypes

        class Limits(ctypes.Structure):
            """JOBOBJECT_EXTENDED_LIMIT_INFORMATION."""

            _fields_ = [
                ("times", ctypes.c_int64 * 2),
                ("flags", wintypes.DWORD),
                ("sizes", ctypes.c_size_t * 2),
                ("active", wintypes.DWORD),
                ("affinity", ctypes.c_size_t),
                ("classes", wintypes.DWORD * 2),
                ("io", ctypes.c_uint64 * 6),
                ("memory", ctypes.c_size_t * 4),
            ]

        self.holds = False
        self._kernel32 = ctypes.WinDLL("kernel32")
        self._kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        self._handle = wintypes.HANDLE(self._kernel32.CreateJobObjectW(None, None))
        limits = Limits(flags=0x2000)
        size = ctypes.sizeof(limits)
        self._kernel32.SetInformationJobObject(self._handle, 9, ctypes.byref(limits), size)

    def start(self, process: subprocess.Popen[bytes]) -> None:
        """Take in a worker that was started suspended, then let it run."""
        import ctypes

        worker = ctypes.c_void_p(int(process._handle))  # type: ignore[attr-defined]
        self.holds = bool(self._kernel32.AssignProcessToJobObject(self._handle, worker))
        ctypes.WinDLL("ntdll").NtResumeProcess(worker)

    def end(self) -> None:
        """Stop every process of the job."""
        self._kernel32.TerminateJobObject(self._handle, 1)
        self._kernel32.CloseHandle(self._handle)


def kill_process_tree(process: subprocess.Popen[bytes]) -> None:
    """Stop the worker and every browser process it started."""
    if sys.platform == "win32":
        if process.poll() is None:
            command = ["taskkill", "/PID", str(process.pid), "/T", "/F"]
            with suppress(OSError, subprocess.TimeoutExpired):
                subprocess.run(command, capture_output=True, check=False, timeout=10)
            with suppress(OSError):
                process.kill()
        return
    # Also when the worker has ended: a browser it left behind is still in its group, and
    # Linux gives no new process that number while the group has members.
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except OSError:
        if process.returncode is None:
            with suppress(OSError):
                process.kill()


def _processes_of(folder: str) -> list[int]:
    """Find the processes on Linux that were started with this folder for their files."""
    found: list[int] = []
    if sys.platform != "linux":
        return found
    for entry in Path("/proc").glob("[0-9]*"):
        for source in ("environ", "cmdline"):
            with suppress(OSError):
                if folder.encode() in (entry / source).read_bytes():
                    found.append(int(entry.name))
                    break
    return found


@contextmanager
def _private_folder() -> Iterator[str]:
    """Give one browser visit a folder for all its files, which then goes away."""
    # The normal folder of macOS has so long a path that browser sockets would not fit.
    folder = tempfile.mkdtemp(prefix="sp-", dir="/tmp" if sys.platform == "darwin" else None)
    try:
        yield folder
    finally:
        for _ in range(15):
            # Playwright gives browsers a process group of their own, so killpg misses them.
            left = _processes_of(folder)
            for pid in left:
                with suppress(OSError):
                    os.kill(pid, signal.SIGKILL)
            shutil.rmtree(folder, ignore_errors=True)
            if not left and not os.path.exists(folder):
                break
            time.sleep(0.2)


def _wait(process: subprocess.Popen[bytes], limit: float) -> int:
    """Wait for the exit code; gives up after limit seconds or when the task is cancelled."""
    stop, end = STOP.get(), time.monotonic() + limit
    while stop is not None:
        with suppress(subprocess.TimeoutExpired):
            return process.wait(0.1)
        if stop.is_set() or time.monotonic() >= end:
            raise subprocess.TimeoutExpired(process.args, limit)
    return process.wait(limit)


def _run(command: list[str], job: bytes, limit: float, **options: Any) -> tuple[bytes, str, str]:
    """Run a command to its end or limit; returns its output, its errors and how it ended."""
    # Files, not pipes: a pipe stays open, and blocks, as long as any process has it.
    with (
        tempfile.TemporaryFile(dir=options["cwd"]) as stdin,
        tempfile.TemporaryFile(dir=options["cwd"]) as stdout,
        tempfile.TemporaryFile(dir=options["cwd"]) as stderr,
    ):
        stdin.write(job)
        stdin.seek(0)
        ended = f"timed out after {limit:.0f} s"
        process = None
        held = _WindowsJob() if sys.platform == "win32" else None
        try:
            process = subprocess.Popen(
                command, stdin=stdin, stdout=stdout, stderr=stderr, **options
            )
            if held is not None:
                held.start(process)
            with suppress(subprocess.TimeoutExpired):
                ended = f"worker failed (exit {_wait(process, limit)})"
        finally:
            if held is not None:
                held.end()
            if process is not None:
                if held is None or not held.holds:
                    kill_process_tree(process)
                with suppress(subprocess.TimeoutExpired):
                    process.wait(STOP_TIME)
        stdout.seek(0)
        stderr.seek(0)
        return stdout.read(), stderr.read().decode("utf-8", errors="replace").strip(), ended


def run_worker(
    engine: str,
    python: str,
    script: Path,
    job: dict[str, Any],
    limit: float,
    *,
    env: dict[str, str] | None = None,
    proxy: str | None = None,
) -> dict[str, Any]:
    """Run one JSON job in a worker process; afterwards nothing of it runs or stays on disk.

    ``env`` holds what the worker needs on top of the environment of this program.
    """
    stop = STOP.get()
    if stop is not None and stop.is_set():
        raise FetchError(f"{engine} was cancelled before it started")
    secret_proxy = proxy if proxy is not None else job.get("proxy")
    if not isinstance(secret_proxy, str):
        secret_proxy = None
    options: dict[str, Any] = (
        {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | _CREATE_SUSPENDED}
        if sys.platform == "win32"
        else {"start_new_session": True}
    )
    # Keeps the folder of the worker script out of its import path.
    child_env = {**os.environ, **(env or {}), "PYTHONSAFEPATH": "1"}
    # The worker runs in another folder, where relative paths would lead nowhere.
    if child_env.get("PYTHONPATH"):
        paths = child_env["PYTHONPATH"].split(os.pathsep)
        child_env["PYTHONPATH"] = os.pathsep.join(os.path.abspath(path) for path in paths)
    program = os.path.abspath(python) if os.path.dirname(python) else python
    command = [program, os.path.abspath(script)]
    with _private_folder() as folder:
        child_env.update(TMPDIR=folder, TEMP=folder, TMP=folder)
        output, errors, ended = _run(
            command, json.dumps(job).encode("utf-8"), limit, env=child_env, cwd=folder, **options
        )
    for line in reversed(output.decode("utf-8", errors="replace").splitlines()):
        if line.startswith(RESULT_PREFIX):
            with suppress(ValueError):
                parsed = json.loads(line.removeprefix(RESULT_PREFIX))
                if isinstance(parsed, dict):
                    return parsed
    detail = redact(errors, secret_proxy)[-400:]
    raise FetchError(f"{engine} {ended}" + (f": {detail}" if detail else ""))
