from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, TypeVar
from urllib.parse import urlencode, urlsplit

T = TypeVar("T")

BROWSER_LOCK = threading.Lock()

_CHROME_PATHS = (
    "/opt/google/chrome/chrome",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
)
_CHROME_COMMANDS = ("google-chrome", "google-chrome-stable")
_WINDOWS_ROOTS = ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")


def without_display() -> bool:
    """True on a Linux machine that has no screen, such as a server."""
    return sys.platform.startswith("linux") and not os.environ.get("DISPLAY")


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


@contextmanager
def virtual_display() -> Iterator[bool]:
    """Give a server a screen through Xvfb; yields False when a window is impossible."""
    if not without_display():
        yield True
        return
    if shutil.which("Xvfb") is None:
        yield False
        return
    read_end, write_end = os.pipe()
    command = ["Xvfb", "-displayfd", str(write_end), "-screen", "0", "1920x1080x24"]
    process = subprocess.Popen(
        [*command, "-nolisten", "tcp"],
        pass_fds=(write_end,),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    os.close(write_end)
    try:
        with os.fdopen(read_end) as reader:
            number = reader.readline().strip()
        if number:
            os.environ["DISPLAY"] = f":{number}"
        yield bool(number)
    finally:
        os.environ.pop("DISPLAY", None)
        process.terminate()
        process.wait(timeout=10)


def run_in_thread(job: Callable[[], T]) -> T:
    """Run a sync browser in its own thread, so it also works inside asyncio."""
    result: list[T] = []
    failure: list[BaseException] = []

    def work() -> None:
        try:
            result.append(job())
        except BaseException as exc:
            failure.append(exc)

    thread = threading.Thread(target=work, name="StealthPlex-browser", daemon=True)
    thread.start()
    thread.join()
    if failure:
        raise failure[0]
    return result[0]


def with_params(url: str, params: dict[str, Any] | None) -> str:
    """Add query parameters to a URL for browsers, which only take a URL."""
    if not params:
        return url
    parts = urlsplit(url)
    query = "&".join(part for part in (parts.query, urlencode(params, doseq=True)) if part)
    return parts._replace(query=query).geturl()
