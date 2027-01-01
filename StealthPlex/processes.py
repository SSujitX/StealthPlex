"""Shared subprocess runner and process-tree cleanup for browser worker engines."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any

from StealthPlex.exceptions import FetchError
from StealthPlex.network import redact

RESULT_PREFIX = "STEALTHPLEX_RESULT "
# What a browser may take to close and hand over its page after its time is up.
STOP_TIME = 5.0
_CREATE_SUSPENDED = 0x4


class _WindowsJob:
    """Windows job object: holds a worker with all it starts, and ends them together."""

    def __init__(self, process: subprocess.Popen[bytes]) -> None:
        """Put a worker that was started suspended into a new job, then let it run."""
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

        self._kernel32 = ctypes.WinDLL("kernel32")
        self._kernel32.CreateJobObjectW.restype = wintypes.HANDLE
        worker = wintypes.HANDLE(int(process._handle))  # type: ignore[attr-defined]
        try:
            self._handle = wintypes.HANDLE(self._kernel32.CreateJobObjectW(None, None))
            # Windows ends the job also when this program itself is killed.
            limits = Limits(flags=0x2000)
            size = ctypes.sizeof(limits)
            self._kernel32.SetInformationJobObject(self._handle, 9, ctypes.byref(limits), size)
            self.holds = bool(self._kernel32.AssignProcessToJobObject(self._handle, worker))
        finally:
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


@contextmanager
def _private_folder() -> Iterator[str]:
    """Give one browser visit a folder for all its files, which then goes away."""
    folder = tempfile.mkdtemp(prefix="sp-")
    try:
        yield folder
    finally:
        for _ in range(15):
            shutil.rmtree(folder, ignore_errors=True)
            if not os.path.exists(folder):
                break
            time.sleep(0.2)


def _talk(
    process: subprocess.Popen[bytes], job: bytes, limit: float
) -> tuple[bytes, bytes] | None:
    """Send the job and return what the worker wrote; None when it has to be stopped first."""
    deadline = time.monotonic() + limit
    send: bytes | None = job
    while True:
        try:
            return process.communicate(send, min(0.5, max(0.0, deadline - time.monotonic())))
        except subprocess.TimeoutExpired:
            send = None
        # An ended worker can leave a browser behind that keeps its output open.
        if process.poll() is not None or time.monotonic() >= deadline:
            return None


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
    """Run one JSON job in a worker process; afterwards nothing of it runs or stays on disk."""
    secret_proxy = proxy if proxy is not None else job.get("proxy")
    if not isinstance(secret_proxy, str):
        secret_proxy = None
    options: dict[str, Any] = (
        {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | _CREATE_SUSPENDED}
        if sys.platform == "win32"
        else {"start_new_session": True}
    )
    # Keeps the folder of the worker script out of its import path.
    child_env = {**(os.environ if env is None else env), "PYTHONSAFEPATH": "1"}
    with _private_folder() as folder:
        child_env.update(TMPDIR=folder, TEMP=folder, TMP=folder)
        with subprocess.Popen(
            [python, str(script)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=child_env,
            cwd=folder,
            **options,
        ) as process:
            held = _WindowsJob(process) if sys.platform == "win32" else None
            written = None
            try:
                written = _talk(process, json.dumps(job).encode("utf-8"), limit)
                late = process.poll() is None
            finally:
                if held is not None:
                    held.end()
                if held is None or not held.holds:
                    kill_process_tree(process)
            if written is None:
                with suppress(subprocess.TimeoutExpired):
                    written = process.communicate(timeout=STOP_TIME)
    output, errors = written or (b"", b"")
    for line in reversed(output.decode("utf-8", errors="replace").splitlines()):
        if line.startswith(RESULT_PREFIX):
            with suppress(ValueError):
                parsed = json.loads(line.removeprefix(RESULT_PREFIX))
                if isinstance(parsed, dict):
                    return parsed
    if late:
        raise FetchError(f"{engine} timed out after {limit:.0f} s")
    detail = errors.decode("utf-8", errors="replace").strip()
    detail = redact(detail, secret_proxy)[-400:]
    raise FetchError(f"{engine} worker failed (exit {process.returncode}): {detail}")
