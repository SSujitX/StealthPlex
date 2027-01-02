from __future__ import annotations

import os
import select
import shutil
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

BROWSER_LOCK = threading.Lock()

_DISPLAY_TIMEOUT = 10.0
_STOP_TIMEOUT = 5.0
_OWN_DISPLAY: str | None = None
# Other threads must never see only one of DISPLAY and _OWN_DISPLAY changed.
_DISPLAY_LOCK = threading.Lock()

_CHROME_PATHS = (
    "/opt/google/chrome/chrome",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
)
_CHROME_COMMANDS = ("google-chrome", "google-chrome-stable")
_BRAVE_PATHS = (
    "/opt/brave.com/brave/brave",
    "/opt/brave-bin/brave",
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
)
_BRAVE_ON_WINDOWS = "BraveSoftware/Brave-Browser/Application/brave.exe"
_WINDOWS_ROOTS = ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")


def without_display() -> bool:
    """True on a Linux machine that has no screen, such as a server."""
    if not sys.platform.startswith("linux"):
        return False
    with _DISPLAY_LOCK:
        display = os.environ.get("DISPLAY")
        return not display or display == _OWN_DISPLAY


def can_open_window() -> bool:
    """True if a browser window is possible, on a real screen or on one from Xvfb."""
    return not without_display() or shutil.which("Xvfb") is not None


def has_chrome() -> bool:
    """True if Google Chrome is installed in its normal place."""
    if sys.platform == "win32":
        roots = (os.environ.get(name) for name in _WINDOWS_ROOTS)
        return any(
            root and (Path(root) / "Google/Chrome/Application/chrome.exe").exists()
            for root in roots
        )
    paths = any(Path(path).exists() for path in _CHROME_PATHS)
    return paths or any(shutil.which(command) for command in _CHROME_COMMANDS)


def find_brave() -> str | None:
    """Path of the Brave browser if it is installed in its normal place."""
    if sys.platform == "win32":
        roots = (os.environ.get(name) for name in _WINDOWS_ROOTS)
        paths = [str(Path(root) / _BRAVE_ON_WINDOWS) for root in roots if root]
    else:
        paths = list(_BRAVE_PATHS)
    return next((path for path in paths if Path(path).exists()), None)


def preferred_browser(*, headless: bool) -> str | None:
    """Path of Brave if it beats Chrome: in a window on Linux, or when Chrome is missing."""
    if has_chrome() and (headless or not sys.platform.startswith("linux")):
        return None
    return find_brave()


def _read_display_number(fd: int, timeout: float = _DISPLAY_TIMEOUT) -> str:
    """Read the display number line from Xvfb's pipe within timeout seconds."""
    deadline = time.monotonic() + timeout
    chunks = bytearray()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return ""
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                return ""
            data = os.read(fd, 64)
            if not data:
                break
            chunks.extend(data)
            if b"\n" in data:
                break
    finally:
        with suppress(OSError):
            os.close(fd)
    if not chunks:
        return ""
    return chunks.decode("ascii", errors="replace").splitlines()[0].strip()


def _stop_process(process: subprocess.Popen[Any]) -> None:
    """Stop Xvfb, escalating to kill without masking caller exceptions."""
    with suppress(Exception):
        if process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=_STOP_TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            with suppress(subprocess.TimeoutExpired):
                process.wait(timeout=_STOP_TIMEOUT)


@contextmanager
def virtual_display() -> Iterator[bool]:
    """Give a server a screen through Xvfb; yields False when a window is impossible."""
    global _OWN_DISPLAY
    if not without_display():
        yield True
        return
    if shutil.which("Xvfb") is None:
        yield False
        return
    read_end, write_end = os.pipe()
    command = ["Xvfb", "-displayfd", str(write_end), "-screen", "0", "1920x1080x24"]
    try:
        process = subprocess.Popen(
            [*command, "-nolisten", "tcp"],
            pass_fds=(write_end,),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except BaseException:
        with suppress(OSError):
            os.close(read_end)
        with suppress(OSError):
            os.close(write_end)
        raise
    with suppress(OSError):
        os.close(write_end)
    previous_display = os.environ.get("DISPLAY")
    previous_own = _OWN_DISPLAY
    changed = False
    try:
        number = _read_display_number(read_end, _DISPLAY_TIMEOUT)
        if number:
            display = f":{number}"
            with _DISPLAY_LOCK:
                _OWN_DISPLAY = display
                os.environ["DISPLAY"] = display
            changed = True
        else:
            _stop_process(process)
        yield bool(number)
    finally:
        if changed:
            with _DISPLAY_LOCK:
                if previous_display is None:
                    os.environ.pop("DISPLAY", None)
                else:
                    os.environ["DISPLAY"] = previous_display
                _OWN_DISPLAY = previous_own
        _stop_process(process)


def with_params(url: str, params: dict[str, Any] | None) -> str:
    """Add query parameters to a URL for browsers, which only take a URL."""
    if not params:
        return url
    parts = urlsplit(url)
    query = "&".join(part for part in (parts.query, urlencode(params, doseq=True)) if part)
    return parts._replace(query=query).geturl()
