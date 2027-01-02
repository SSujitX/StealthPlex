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
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from StealthPlex.clock import browser_zone

# Browsers that may run at the same time, for different sites; each needs about 0.5 GB.
MOST_BROWSERS = max(1, min(3, (os.cpu_count() or 2) // 2))
BROWSER_SLOTS = threading.BoundedSemaphore(MOST_BROWSERS)

# Without this, a fresh Brave downloads 30 to 90 MB for itself at each start, and Chrome some
# as well, also through a proxy.
_QUIET_ARGS = ("--disable-component-update",)
# Brave opens a normal window in memory with these, so a server needs no screen and no Xvfb.
_IN_MEMORY_ARGS = (
    "--ozone-platform=headless",
    "--ozone-override-screen-size=1920,1080",
    "--use-angle=swiftshader-webgl",
    "--enable-unsafe-swiftshader",
    # Without these a page sees a computer that has no mouse.
    "--blink-settings=primaryPointerType=4,availablePointerTypes=4,"
    "primaryHoverType=2,availableHoverTypes=2",
)

_DISPLAY_TIMEOUT = 10.0
_STOP_TIMEOUT = 5.0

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


@dataclass(frozen=True, slots=True)
class Screen:
    """Where a browser opens: is a window possible, and the environment it needs for it."""

    visible: bool
    env: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Window:
    """How a browser starts on this machine; brave is None when it is Chrome."""

    hidden: bool
    brave: str | None
    args: tuple[str, ...] = _QUIET_ARGS
    env: dict[str, str] = field(default_factory=dict)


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


def installed_brave() -> str | None:
    """Path of the Brave browser if the user installed it in its normal place."""
    if sys.platform == "win32":
        roots = (os.environ.get(name) for name in _WINDOWS_ROOTS)
        paths = [str(Path(root) / _BRAVE_ON_WINDOWS) for root in roots if root]
    else:
        paths = list(_BRAVE_PATHS)
    return next((path for path in paths if Path(path).exists()), None)


def find_brave() -> str | None:
    """Path of Brave: the one of the user, or else the one StealthPlex downloaded."""
    from StealthPlex.provision import find_managed_brave

    return installed_brave() or find_managed_brave()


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
def virtual_display() -> Iterator[Screen]:
    """Give one browser on a server a screen of its own through Xvfb."""
    if not without_display():
        yield Screen(visible=True)
        return
    if shutil.which("Xvfb") is None:
        yield Screen(visible=False)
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
    try:
        number = _read_display_number(read_end, _DISPLAY_TIMEOUT)
        if not number:
            _stop_process(process)
        yield Screen(bool(number), {"DISPLAY": f":{number}"} if number else {})
    finally:
        _stop_process(process)


@contextmanager
def open_window(
    headless: bool | None,
    proxy: str | None = None,
    seconds: float = 60.0,
    *,
    chrome_first: bool = False,
) -> Iterator[Window]:
    """Pick Brave or Chrome and give it what it needs to open a window on this machine."""
    zone = browser_zone(proxy, seconds)
    env = {"TZ": zone} if zone else {}
    use_chrome = chrome_first and has_chrome()
    brave = None if use_chrome else preferred_browser(headless=bool(headless))
    if headless or not without_display():
        yield Window(bool(headless), brave, env=env)
    elif brave:
        yield Window(False, brave, (*_QUIET_ARGS, *_IN_MEMORY_ARGS), env)
    else:
        with virtual_display() as screen:
            hidden = headless is None and not screen.visible
            yield Window(hidden, None, env=screen.env | env)


def with_params(url: str, params: dict[str, Any] | None) -> str:
    """Add query parameters to a URL for browsers, which only take a URL."""
    if not params:
        return url
    parts = urlsplit(url)
    query = "&".join(part for part in (parts.query, urlencode(params, doseq=True)) if part)
    return parts._replace(query=query).geturl()
