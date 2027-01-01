"""Shared subprocess runner and process-tree cleanup for browser worker engines."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from contextlib import suppress
from pathlib import Path
from typing import Any

from StealthPlex.exceptions import FetchError
from StealthPlex.network import redact

RESULT_PREFIX = "STEALTHPLEX_RESULT "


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
    """Run one JSON job in a worker process; kills the process tree on timeout."""
    secret_proxy = proxy if proxy is not None else job.get("proxy")
    if not isinstance(secret_proxy, str):
        secret_proxy = None
    options: dict[str, Any] = (
        {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
        if sys.platform == "win32"
        else {"start_new_session": True}
    )
    # Keeps the folder of the worker script out of its import path.
    child_env = {**(os.environ if env is None else env), "PYTHONSAFEPATH": "1"}
    with subprocess.Popen(
        [python, str(script)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=child_env,
        **options,
    ) as process:
        try:
            output, errors = process.communicate(json.dumps(job).encode("utf-8"), limit)
        except subprocess.TimeoutExpired:
            raise FetchError(f"{engine} timed out after {limit:.0f} s") from None
        finally:
            kill_process_tree(process)
    for line in reversed(output.decode("utf-8", errors="replace").splitlines()):
        if line.startswith(RESULT_PREFIX):
            with suppress(ValueError):
                parsed = json.loads(line.removeprefix(RESULT_PREFIX))
                if isinstance(parsed, dict):
                    return parsed
    detail = errors.decode("utf-8", errors="replace").strip()
    detail = redact(detail, secret_proxy)[-400:]
    raise FetchError(f"{engine} worker failed (exit {process.returncode}): {detail}")
