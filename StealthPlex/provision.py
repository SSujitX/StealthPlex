"""Automatic managed Brave browser provisioning and Linux dependency checks."""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import http.client
import json
import os
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from collections.abc import Iterator, Sequence
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

from StealthPlex.browsers import has_chrome, installed_brave
from StealthPlex.engines.camoucat.engine import parse_version_tuple
from StealthPlex.exceptions import BrowserUnavailable, FetchError, StealthPlexError
from StealthPlex.home import stealthplex_home
from StealthPlex.processes import STOP
from StealthPlex.progress import Messages

RELEASES_BASE_URL = "https://github.com/brave/brave-browser/releases"
VERSIONS_BASE_URL = "https://versions.brave.com/latest"
RELEASE_NOTES_URL = "https://brave.com/latest/"
_DEFAULT_RELEASES_BASE_URL = RELEASES_BASE_URL
_DEFAULT_VERSIONS_BASE_URL = VERSIONS_BASE_URL
_DEFAULT_RELEASE_NOTES_URL = RELEASE_NOTES_URL

USER_AGENT = "Mozilla/5.0"
MARKER_FILENAME = ".stealthplex_brave.json"
UPDATE_STATE_FILENAME = ".update_attempt.json"
LOCK_FILENAME = ".install.lock"

RENEW_AFTER_SECONDS = 21 * 24 * 60 * 60
RETRY_RENEW_AFTER_SECONDS = 24 * 60 * 60
STALL_TIMEOUT = 30.0
MAX_DOWNLOAD_ATTEMPTS = 3
# The whole download, for a connection that never quite stalls.
DOWNLOAD_LIMIT = 30 * 60.0
# A package manager that waits for something or hangs.
_INSTALL_LIMIT = 15 * 60.0
_LOOK_UP_LIMIT = 60.0
# The server has a problem of its own, so another try may help.
_TRY_AGAIN_STATUS = frozenset({408, 429, 500, 502, 503, 504})
CHUNK_SIZE = 65_536

_NO_DOWNLOAD_VALUES = frozenset({"1", "true", "yes"})
_SHA256_RE = re.compile(r"^([0-9a-fA-F]{64})(?:\s+\*?(.+?))?\s*$")
_TAG_VERSION_RE = re.compile(r"/tag/v(\d+\.\d+\.\d+)(?:[/?#\"'<\s]|$)")
_PLAIN_VERSION_RE = re.compile(r"\bv?(\d+\.\d+\.\d+)\b")
_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.IGNORECASE)
_LDD_MISSING_RE = re.compile(r"^\s*(\S+)\s+=>\s+not found\b")

# What ensure_browser() found: until when it counts, and the problem if there was one.
_CHECKED: dict[tuple[Path, bool], tuple[float, str | None]] = {}
_CHECK_AGAIN_AFTER = 24 * 60 * 60.0
_TRY_AGAIN_AFTER = 10 * 60.0
_SETUP_LOCK = threading.Lock()
_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS: dict[Path, threading.Lock] = {}

_FONT_EXTENSIONS = frozenset({".ttf", ".otf", ".ttc", ".pfb", ".pcf", ".gz"})
_FONT_DIRS = (Path("/usr/share/fonts"), Path("/usr/local/share/fonts"))

_APT_T64_MAP: dict[str, tuple[str, ...]] = {
    "libasound2": ("libasound2t64", "libasound2"),
    "libasound2t64": ("libasound2t64", "libasound2"),
    "libatk1.0-0": ("libatk1.0-0t64", "libatk1.0-0"),
    "libatk1.0-0t64": ("libatk1.0-0t64", "libatk1.0-0"),
    "libatk-bridge2.0-0": ("libatk-bridge2.0-0t64", "libatk-bridge2.0-0"),
    "libatk-bridge2.0-0t64": ("libatk-bridge2.0-0t64", "libatk-bridge2.0-0"),
    "libatspi2.0-0": ("libatspi2.0-0t64", "libatspi2.0-0"),
    "libatspi2.0-0t64": ("libatspi2.0-0t64", "libatspi2.0-0"),
    "libcups2": ("libcups2t64", "libcups2"),
    "libcups2t64": ("libcups2t64", "libcups2"),
    "libglib2.0-0": ("libglib2.0-0t64", "libglib2.0-0"),
    "libglib2.0-0t64": ("libglib2.0-0t64", "libglib2.0-0"),
    "libgtk-3-0": ("libgtk-3-0t64", "libgtk-3-0"),
    "libgtk-3-0t64": ("libgtk-3-0t64", "libgtk-3-0"),
}

_LINUX_FONT_PACKAGES: dict[str, tuple[str, ...]] = {
    "apt": ("fonts-liberation", "fonts-dejavu-core"),
    "dnf": ("liberation-fonts", "dejavu-sans-fonts"),
    "yum": ("liberation-fonts", "dejavu-sans-fonts"),
    "pacman": ("ttf-liberation", "ttf-dejavu"),
    "zypper": ("liberation-fonts", "dejavu-fonts"),
}

_LINUX_LIB_PACKAGES: dict[str, dict[str, tuple[str, ...]]] = {
    "apt": {
        "libasound.so": ("libasound2t64", "libasound2"),
        "libatk-1.0.so": ("libatk1.0-0t64", "libatk1.0-0"),
        "libatk-bridge-2.0.so": ("libatk-bridge2.0-0t64", "libatk-bridge2.0-0"),
        "libatspi.so": ("libatspi2.0-0t64", "libatspi2.0-0"),
        "libcairo.so": ("libcairo2",),
        "libcups.so": ("libcups2t64", "libcups2"),
        "libdbus-1.so": ("libdbus-1-3",),
        "libdrm.so": ("libdrm2",),
        "libexpat.so": ("libexpat1",),
        "libfontconfig.so": ("libfontconfig1",),
        "libfreetype.so": ("libfreetype6",),
        "libgbm.so": ("libgbm1",),
        "libgdk-3.so": ("libgtk-3-0t64", "libgtk-3-0"),
        "libgio-2.0.so": ("libglib2.0-0t64", "libglib2.0-0"),
        "libglib-2.0.so": ("libglib2.0-0t64", "libglib2.0-0"),
        "libgobject-2.0.so": ("libglib2.0-0t64", "libglib2.0-0"),
        "libgtk-3.so": ("libgtk-3-0t64", "libgtk-3-0"),
        "libnspr4.so": ("libnspr4",),
        "libnss3.so": ("libnss3",),
        "libnssutil3.so": ("libnss3",),
        "libpango-1.0.so": ("libpango-1.0-0",),
        "libsmime3.so": ("libnss3",),
        "libwayland-client.so": ("libwayland-client0",),
        "libX11.so": ("libx11-6",),
        "libX11-xcb.so": ("libx11-xcb1",),
        "libxcb.so": ("libxcb1",),
        "libXcomposite.so": ("libxcomposite1",),
        "libXcursor.so": ("libxcursor1",),
        "libXdamage.so": ("libxdamage1",),
        "libXext.so": ("libxext6",),
        "libXfixes.so": ("libxfixes3",),
        "libXi.so": ("libxi6",),
        "libxkbcommon.so": ("libxkbcommon0",),
        "libXrandr.so": ("libxrandr2",),
        "libXrender.so": ("libxrender1",),
        "libxshmfence.so": ("libxshmfence1",),
        "libXtst.so": ("libxtst6",),
    },
    "dnf": {
        "libasound.so": ("alsa-lib",),
        "libatk-1.0.so": ("atk", "at-spi2-atk"),
        "libatk-bridge-2.0.so": ("at-spi2-atk",),
        "libatspi.so": ("at-spi2-core",),
        "libcairo.so": ("cairo",),
        "libcups.so": ("cups-libs",),
        "libdbus-1.so": ("dbus-libs",),
        "libdrm.so": ("libdrm",),
        "libexpat.so": ("expat",),
        "libfontconfig.so": ("fontconfig",),
        "libfreetype.so": ("freetype",),
        "libgbm.so": ("mesa-libgbm",),
        "libgdk-3.so": ("gtk3",),
        "libgio-2.0.so": ("glib2",),
        "libglib-2.0.so": ("glib2",),
        "libgobject-2.0.so": ("glib2",),
        "libgtk-3.so": ("gtk3",),
        "libnspr4.so": ("nspr",),
        "libnss3.so": ("nss",),
        "libnssutil3.so": ("nss-util", "nss"),
        "libpango-1.0.so": ("pango",),
        "libsmime3.so": ("nss",),
        "libwayland-client.so": ("libwayland-client", "wayland-client"),
        "libX11.so": ("libX11",),
        "libX11-xcb.so": ("libX11-xcb", "libX11"),
        "libxcb.so": ("libxcb",),
        "libXcomposite.so": ("libXcomposite",),
        "libXcursor.so": ("libXcursor",),
        "libXdamage.so": ("libXdamage",),
        "libXext.so": ("libXext",),
        "libXfixes.so": ("libXfixes",),
        "libXi.so": ("libXi",),
        "libxkbcommon.so": ("libxkbcommon",),
        "libXrandr.so": ("libXrandr",),
        "libXrender.so": ("libXrender",),
        "libxshmfence.so": ("libxshmfence",),
        "libXtst.so": ("libXtst",),
    },
    "pacman": {
        "libasound.so": ("alsa-lib",),
        "libatk-1.0.so": ("at-spi2-core",),
        "libatk-bridge-2.0.so": ("at-spi2-core",),
        "libatspi.so": ("at-spi2-core",),
        "libcairo.so": ("cairo",),
        "libcups.so": ("libcups",),
        "libdbus-1.so": ("dbus",),
        "libdrm.so": ("libdrm",),
        "libexpat.so": ("expat",),
        "libfontconfig.so": ("fontconfig",),
        "libfreetype.so": ("freetype2",),
        "libgbm.so": ("mesa",),
        "libgdk-3.so": ("gtk3",),
        "libgio-2.0.so": ("glib2",),
        "libglib-2.0.so": ("glib2",),
        "libgobject-2.0.so": ("glib2",),
        "libgtk-3.so": ("gtk3",),
        "libnspr4.so": ("nspr",),
        "libnss3.so": ("nss",),
        "libnssutil3.so": ("nss",),
        "libpango-1.0.so": ("pango",),
        "libsmime3.so": ("nss",),
        "libwayland-client.so": ("wayland",),
        "libX11.so": ("libx11",),
        "libX11-xcb.so": ("libx11",),
        "libxcb.so": ("libxcb",),
        "libXcomposite.so": ("libxcomposite",),
        "libXcursor.so": ("libxcursor",),
        "libXdamage.so": ("libxdamage",),
        "libXext.so": ("libxext",),
        "libXfixes.so": ("libxfixes",),
        "libXi.so": ("libxi",),
        "libxkbcommon.so": ("libxkbcommon",),
        "libXrandr.so": ("libxrandr",),
        "libXrender.so": ("libxrender",),
        "libxshmfence.so": ("libxshmfence",),
        "libXtst.so": ("libxtst",),
    },
    "zypper": {
        "libasound.so": ("libasound2",),
        "libatk-1.0.so": ("libatk-1_0-0",),
        "libatk-bridge-2.0.so": ("libatk-bridge-2_0-0",),
        "libatspi.so": ("libatspi0",),
        "libcairo.so": ("libcairo2",),
        "libcups.so": ("libcups2",),
        "libdbus-1.so": ("libdbus-1-3",),
        "libdrm.so": ("libdrm2",),
        "libexpat.so": ("libexpat1",),
        "libfontconfig.so": ("fontconfig",),
        "libfreetype.so": ("libfreetype6",),
        "libgbm.so": ("libgbm1",),
        "libgdk-3.so": ("libgtk-3-0",),
        "libgio-2.0.so": ("libgio-2_0-0",),
        "libglib-2.0.so": ("libglib-2_0-0",),
        "libgobject-2.0.so": ("libgobject-2_0-0",),
        "libgtk-3.so": ("libgtk-3-0",),
        "libnspr4.so": ("mozilla-nspr",),
        "libnss3.so": ("mozilla-nss",),
        "libnssutil3.so": ("mozilla-nss",),
        "libpango-1.0.so": ("libpango-1_0-0",),
        "libsmime3.so": ("mozilla-nss",),
        "libwayland-client.so": ("libwayland-client0",),
        "libX11.so": ("libX11-6",),
        "libX11-xcb.so": ("libX11-xcb1",),
        "libxcb.so": ("libxcb1",),
        "libXcomposite.so": ("libXcomposite1",),
        "libXcursor.so": ("libXcursor1",),
        "libXdamage.so": ("libXdamage1",),
        "libXext.so": ("libXext6",),
        "libXfixes.so": ("libXfixes3",),
        "libXi.so": ("libXi6",),
        "libxkbcommon.so": ("libxkbcommon0",),
        "libXrandr.so": ("libXrandr2",),
        "libXrender.so": ("libXrender1",),
        "libxshmfence.so": ("libxshmfence1",),
        "libXtst.so": ("libXtst6",),
    },
}


@dataclass(frozen=True, slots=True)
class _PlatformSpec:
    """Platform-specific Brave archive naming and executable path."""

    key: str
    asset_template: str
    versions_slug: str
    program_relpath: str

    def asset_name(self, version: str) -> str:
        """Format the release ZIP filename for version."""
        return self.asset_template.format(version=version)


@dataclass(frozen=True, slots=True)
class _ManagedCopy:
    """Validated complete managed Brave directory under stealthplex_home()/browsers."""

    directory: Path
    program: Path
    version: str
    installed_at: float


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Stop at the first 3xx redirect so Location headers can be read directly."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        """Prevent automatic redirect following."""
        return None


def _browsers_dir() -> Path:
    """Return directory storing managed Brave copies."""
    return stealthplex_home() / "browsers"


def _no_download() -> bool:
    """Return True when STEALTHPLEX_NO_DOWNLOAD disables downloads and installs."""
    return os.environ.get("STEALTHPLEX_NO_DOWNLOAD", "").strip().lower() in _NO_DOWNLOAD_VALUES


def reset_browser_cache() -> None:
    """Forget what ensure_browser() found before."""
    _CHECKED.clear()


class _Cancelled(FetchError):
    """The task that wanted the browser was cancelled."""


def _stop_if_cancelled() -> None:
    """End the setup when the async task that started it was cancelled."""
    stop = STOP.get()
    if stop is not None and stop.is_set():
        raise _Cancelled("cancelled")


def _is_musl_linux() -> bool:
    """Return True on Alpine or musl-based Linux systems where Brave cannot run."""
    if not sys.platform.startswith("linux"):
        return False
    libc_name, _ = platform.libc_ver()
    if "musl" in libc_name.lower():
        return True
    if Path("/etc/alpine-release").exists():
        return True
    if not libc_name:
        lib_dir = Path("/lib")
        if lib_dir.is_dir() and any(lib_dir.glob("ld-musl-*.so*")):
            return True
    return False


def _platform_spec() -> _PlatformSpec:
    """Resolve current OS/CPU to Brave release asset naming or raise EngineUnavailable."""
    machine = platform.machine().lower()
    if sys.platform == "win32":
        if machine in ("amd64", "x86_64"):
            return _PlatformSpec(
                "win32-x64",
                "brave-v{version}-win32-x64.zip",
                "release-windows-x64.version",
                "brave.exe",
            )
        if machine in ("arm64", "aarch64"):
            return _PlatformSpec(
                "win32-arm64",
                "brave-v{version}-win32-arm64.zip",
                "release-windows-arm64.version",
                "brave.exe",
            )
        if machine in ("x86", "i386", "i686"):
            return _PlatformSpec(
                "win32-ia32",
                "brave-v{version}-win32-ia32.zip",
                "release-windows-x86.version",
                "brave.exe",
            )
        raise BrowserUnavailable(
            f"there is no Brave to download for Windows CPU {machine!r}",
        )

    if sys.platform == "darwin":
        program = "Brave Browser.app/Contents/MacOS/Brave Browser"
        if machine in ("arm64", "aarch64"):
            return _PlatformSpec(
                "darwin-arm64",
                "brave-v{version}-darwin-arm64.zip",
                "release-macos-arm64.version",
                program,
            )
        if machine in ("x86_64", "amd64"):
            return _PlatformSpec(
                "darwin-x64",
                "brave-v{version}-darwin-x64.zip",
                "release-macos-x64.version",
                program,
            )
        raise BrowserUnavailable(
            f"there is no Brave to download for macOS CPU {machine!r}",
        )

    if sys.platform.startswith("linux"):
        if _is_musl_linux():
            raise BrowserUnavailable(
                "browsers do not run on Alpine Linux (musl); use Debian or Ubuntu, "
                "for example python:3.13-slim"
            )
        if machine in ("x86_64", "amd64"):
            return _PlatformSpec(
                "linux-amd64",
                "brave-browser-{version}-linux-amd64.zip",
                "release-linux-x64.version",
                "brave",
            )
        if machine in ("aarch64", "arm64"):
            return _PlatformSpec(
                "linux-arm64",
                "brave-browser-{version}-linux-arm64.zip",
                "release-linux-arm64.version",
                "brave",
            )
        raise BrowserUnavailable(
            f"there is no Brave to download for Linux CPU {machine!r}",
        )

    raise BrowserUnavailable(
        f"there is no Brave to download for platform {sys.platform!r}",
    )


def _read_copy(entry: Path) -> _ManagedCopy | None:
    """Validate one brave-* directory and return its metadata if complete."""
    marker = entry / MARKER_FILENAME
    if not marker.is_file():
        return None
    try:
        data = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    version = data.get("version")
    rel_program = data.get("program")
    if not isinstance(version, str) or not isinstance(rel_program, str):
        return None
    if not parse_version_tuple(version):
        return None
    program = entry / PurePosixPath(rel_program)
    # A power failure can leave empty files behind.
    if not program.is_file() or not program.stat().st_size:
        return None
    if os.name != "nt" and not os.access(program, os.X_OK):
        return None
    raw_ts = data.get("installed_at")
    if isinstance(raw_ts, (int, float)):
        installed_at = float(raw_ts)
    else:
        try:
            installed_at = float(marker.stat().st_mtime)
        except OSError:
            installed_at = 0.0
    return _ManagedCopy(entry, program, version, installed_at)


def _list_managed_copies(root: Path | None = None) -> list[_ManagedCopy]:
    """Return all complete managed Brave copies sorted newest version first."""
    base = root or _browsers_dir()
    if not base.is_dir():
        return []
    found: list[_ManagedCopy] = []
    try:
        with os.scandir(base) as it:
            for item in it:
                if not item.name.startswith("brave-") or not item.is_dir(follow_symlinks=False):
                    continue
                copy = _read_copy(Path(item.path))
                if copy is not None:
                    found.append(copy)
    except OSError:
        return []
    found.sort(key=lambda c: (parse_version_tuple(c.version), c.installed_at), reverse=True)
    return found


def find_managed_brave() -> str | None:
    """Return program path in the newest complete Brave copy below stealthplex_home()/browsers."""
    copies = _list_managed_copies()
    return str(copies[0].program) if copies else None


def _thread_lock_for(path: Path) -> threading.Lock:
    """Return a process-local threading lock for a resolved lockfile path."""
    key = path.resolve(strict=False)
    with _THREAD_LOCKS_GUARD:
        lock = _THREAD_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _THREAD_LOCKS[key] = lock
        return lock


@contextmanager
def _install_lock(browsers_dir: Path) -> Iterator[None]:
    """Serialize installs across threads and processes with an OS kernel file lock."""
    browsers_dir.mkdir(parents=True, exist_ok=True)
    lock_path = browsers_dir / LOCK_FILENAME
    tlock = _thread_lock_for(lock_path)
    with tlock:
        fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
        locked = False
        try:
            if sys.platform == "win32":
                import msvcrt

                if os.fstat(fd).st_size == 0:
                    os.write(fd, b"\0")
                while True:
                    os.lseek(fd, 0, os.SEEK_SET)
                    try:
                        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                        locked = True
                        break
                    except OSError:
                        _stop_if_cancelled()
                        time.sleep(0.05)
            else:
                import fcntl

                while True:
                    try:
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        locked = True
                        break
                    except BlockingIOError:
                        _stop_if_cancelled()
                        time.sleep(0.05)
            yield
        finally:
            if locked:
                if sys.platform == "win32":
                    import msvcrt

                    with suppress(OSError):
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    with suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
            with suppress(OSError):
                os.close(fd)


def _http_opener(*, follow_redirects: bool = True) -> urllib.request.OpenerDirector:
    """Create a urllib opener using only standard environment proxies, never Fetch proxies."""
    handlers: list[Any] = [urllib.request.ProxyHandler()]
    if not follow_redirects:
        handlers.append(_NoRedirectHandler())
    return urllib.request.build_opener(*handlers)


def _make_request(
    url: str, *, extra_headers: dict[str, str] | None = None
) -> urllib.request.Request:
    """Create an HTTP request with a generic User-Agent."""
    headers = {"User-Agent": USER_AGENT}
    if extra_headers:
        headers.update(extra_headers)
    return urllib.request.Request(url, headers=headers)


def _host_label(url: str) -> str:
    """Extract only the host name from url for safe user-facing messages."""
    return urlsplit(url).hostname or "github.com"


def _iter_candidate_versions(
    spec: _PlatformSpec,
    releases_base: str,
    versions_base: str | None,
    notes_url: str | None,
    timeout: float,
) -> Iterator[str]:
    """Yield candidate stable Brave versions newest-first without using the GitHub API."""
    seen: set[str] = set()

    def _clean(ver: str) -> str | None:
        """Normalize and deduplicate one candidate version string."""
        clean = ver.strip().lstrip("v")
        if parse_version_tuple(clean) and clean not in seen:
            seen.add(clean)
            return clean
        return None

    # 1. Primary: GitHub releases/latest redirect (no API rate limit).
    latest_url = f"{releases_base.rstrip('/')}/latest"
    no_redir = _http_opener(follow_redirects=False)
    latest_ver: str | None = None
    try:
        with no_redir.open(_make_request(latest_url), timeout=timeout) as resp:
            loc = resp.headers.get("Location") or resp.geturl()
            match = _TAG_VERSION_RE.search(loc)
            if match:
                latest_ver = _clean(match.group(1))
    except urllib.error.HTTPError as exc:
        if exc.code in (301, 302, 303, 307, 308):
            loc = exc.headers.get("Location", "") if exc.headers else ""
            match = _TAG_VERSION_RE.search(loc)
            if match:
                latest_ver = _clean(match.group(1))
    except OSError:
        pass
    if latest_ver is not None:
        yield latest_ver

    # 2. Official per-platform Brave version endpoint.
    opener = _http_opener(follow_redirects=True)
    if versions_base:
        ver_url = f"{versions_base.rstrip('/')}/{spec.versions_slug}"
        found_ver: str | None = None
        with suppress(OSError, urllib.error.URLError):
            with opener.open(_make_request(ver_url), timeout=timeout) as resp:
                body = resp.read(256).decode("utf-8", errors="replace")
                match = _PLAIN_VERSION_RE.search(body)
                if match:
                    found_ver = _clean(match.group(1))
        if found_ver is not None:
            yield found_ver

    # 3. Fallback list of recent stable releases when latest lacks this platform's asset.
    fallback_urls = [u for u in (notes_url, releases_base) if u]
    for page_url in fallback_urls:
        if len(seen) >= 8:
            break
        html = ""
        with suppress(OSError, urllib.error.URLError):
            with opener.open(_make_request(page_url), timeout=timeout) as resp:
                html = resp.read(250_000).decode("utf-8", errors="replace")
        if not html:
            continue
        for match in _TAG_VERSION_RE.finditer(html):
            ver = _clean(match.group(1))
            if ver is not None:
                yield ver
            if len(seen) >= 8:
                return
        if page_url == notes_url:
            for match in re.finditer(r"\bv(\d+\.\d+\.\d+)\b", html):
                ver = _clean(match.group(1))
                if ver is not None:
                    yield ver
                if len(seen) >= 8:
                    return


def _parse_sha256_file(content: str, asset_name: str) -> str:
    """Parse and validate a GNU sha256sum file matching asset_name."""
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _SHA256_RE.match(line)
        if not match:
            continue
        digest = match.group(1).lower()
        listed_name = match.group(2)
        if listed_name is None or PurePosixPath(listed_name.strip()).name == asset_name:
            return digest
    raise FetchError(f"invalid SHA-256 file format for {asset_name}")


def _resolve_release(
    spec: _PlatformSpec,
    releases_base: str,
    versions_base: str | None,
    notes_url: str | None,
    timeout: float,
) -> tuple[str, str, str]:
    """Return (version, asset_name, expected_sha256) for the newest release with our asset."""
    opener = _http_opener(follow_redirects=True)
    saw_any = False
    last_error = "no release asset found"
    for ver in _iter_candidate_versions(
        spec, releases_base, versions_base, notes_url, timeout
    ):
        _stop_if_cancelled()
        saw_any = True
        asset = spec.asset_name(ver)
        sha_url = f"{releases_base.rstrip('/')}/download/v{ver}/{asset}.sha256"
        try:
            with opener.open(_make_request(sha_url), timeout=timeout) as resp:
                raw = resp.read(4096).decode("utf-8", errors="replace")
            digest = _parse_sha256_file(raw, asset)
            return (ver, asset, digest)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                last_error = f"v{ver} has no {asset}"
                continue
            last_error = f"HTTP {exc.code} while reading checksum for {asset}"
        except (OSError, FetchError) as exc:
            last_error = str(exc)
    if not saw_any:
        raise FetchError(
            f"could not determine the latest Brave version from {_host_label(releases_base)}"
        )
    raise FetchError(f"no Brave release available for {spec.key}: {last_error}")


def _parse_content_range(header: str | None) -> tuple[int, int | None] | None:
    """Parse HTTP Content-Range into (start_byte, total_bytes_or_None)."""
    if not header:
        return None
    match = _CONTENT_RANGE_RE.match(header.strip())
    if not match:
        return None
    start = int(match.group(1))
    total_raw = match.group(3)
    total = None if total_raw == "*" else int(total_raw)
    return (start, total)


def _download_with_resume(
    url: str,
    dest: Path,
    *,
    label: str,
    messages: Messages,
    timeout: float,
    max_attempts: int = MAX_DOWNLOAD_ATTEMPTS,
) -> None:
    """Stream url to dest on disk with Range resume up to max_attempts and stall timeout."""
    opener = _http_opener(follow_redirects=True)
    expected_total: int | None = None
    reported_bytes = 0
    last_error: Exception | None = None
    give_up = time.monotonic() + DOWNLOAD_LIMIT
    host = _host_label(url)

    def _check_status(exc: urllib.error.HTTPError) -> None:
        """Raise unless the same request may work a moment later."""
        if exc.code not in _TRY_AGAIN_STATUS:
            raise FetchError(f"download failed with HTTP {exc.code} from {host}") from None

    def _pause() -> None:
        """Wait before the next attempt, if there is one."""
        if attempt <= max_attempts:
            time.sleep(min(0.5 * attempt, timeout / 4))

    def _open_attempt(offset: int) -> tuple[Any, str, int, int | None]:
        """Open one HTTP stream starting at offset when resuming."""
        extra = {"Range": f"bytes={offset}-"} if offset > 0 else None
        resp = opener.open(_make_request(url, extra_headers=extra), timeout=timeout)
        status = getattr(resp, "status", None) or resp.getcode()
        if offset > 0 and status == 206:
            parsed = _parse_content_range(resp.headers.get("Content-Range"))
            if parsed is None or parsed[0] != offset:
                resp.close()
                raise FetchError("server returned unexpected Content-Range during resume")
            return resp, "ab", offset, parsed[1]
        content_len = resp.headers.get("Content-Length")
        total = int(content_len) if content_len and content_len.isdigit() else None
        return resp, "wb", 0, total

    attempt = 1
    try:
        resp, mode, offset, total = _open_attempt(0)
    except (OSError, TimeoutError, http.client.HTTPException) as exc:
        if isinstance(exc, urllib.error.HTTPError):
            _check_status(exc)
        resp = None
        mode, offset, total = "wb", 0, None
        last_error = exc
        attempt = 2
        _pause()

    expected_total = total
    with messages.download(label, expected_total) as advance:
        while attempt <= max_attempts:
            if resp is None:
                offset = dest.stat().st_size if dest.exists() else 0
                try:
                    resp, mode, offset, new_total = _open_attempt(offset)
                    if new_total is not None:
                        expected_total = new_total
                except urllib.error.HTTPError as exc:
                    if exc.code == 416 and expected_total is not None and offset == expected_total:
                        return
                    if exc.code == 416:
                        dest.unlink(missing_ok=True)
                        last_error = exc
                        attempt += 1
                        continue
                    _check_status(exc)
                    last_error = exc
                    attempt += 1
                    _pause()
                    continue
                except (OSError, TimeoutError, http.client.HTTPException) as exc:
                    last_error = exc
                    attempt += 1
                    _pause()
                    continue

            written = offset
            try:
                with resp, dest.open(mode) as fh:
                    while True:
                        chunk = resp.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        _stop_if_cancelled()
                        if time.monotonic() > give_up:
                            raise FetchError(f"the download from {host} is too slow")
                        fh.write(chunk)
                        written += len(chunk)
                        if written > reported_bytes:
                            delta = written - reported_bytes
                            reported_bytes = written
                            advance(delta)
            except (OSError, TimeoutError, http.client.HTTPException) as exc:
                last_error = exc
                resp = None
                attempt += 1
                _pause()
                continue

            if expected_total is not None and written < expected_total:
                last_error = FetchError(
                    f"incomplete download ({written}/{expected_total} bytes)"
                )
                resp = None
                attempt += 1
                _pause()
                continue
            return

        # Raised in here, so that the message does not end with a tick.
        dest.unlink(missing_ok=True)
        reason = str(last_error) if last_error is not None else "connection failed"
        raise FetchError(f"download failed from {host} after {max_attempts} attempts: {reason}")


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of path by streaming from disk."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(CHUNK_SIZE)
            if not chunk:
                break
            _stop_if_cancelled()
            digest.update(chunk)
    return digest.hexdigest().lower()


def _validate_archive_members(zf: zipfile.ZipFile, dest_dir: Path) -> None:
    """Reject any ZIP member or symlink whose target escapes dest_dir."""
    dest_resolved = dest_dir.resolve()
    for info in zf.infolist():
        raw_name = info.filename
        if "\x00" in raw_name or raw_name.startswith(("/", "\\")):
            raise FetchError(f"unsafe path in archive: {raw_name!r}")
        if PureWindowsPath(raw_name).is_absolute() or PurePosixPath(raw_name).is_absolute():
            raise FetchError(f"unsafe path in archive: {raw_name!r}")
        norm = raw_name.replace("\\", "/")
        parts = PurePosixPath(norm).parts
        if any(part == ".." for part in parts):
            raise FetchError(f"unsafe path in archive: {raw_name!r}")
        if parts and ":" in parts[0]:
            raise FetchError(f"unsafe path in archive: {raw_name!r}")
        target = (dest_resolved / PurePosixPath(*parts)).resolve(strict=False)
        if not target.is_relative_to(dest_resolved):
            raise FetchError(f"unsafe path in archive: {raw_name!r}")

        mode = (info.external_attr >> 16) & 0o170000
        if mode == stat.S_IFLNK:
            link_target = zf.read(info).decode("utf-8", errors="surrogateescape")
            if "\x00" in link_target or link_target.startswith(("/", "\\")):
                raise FetchError(f"unsafe symlink in archive: {raw_name!r}")
            if PureWindowsPath(link_target).is_absolute():
                raise FetchError(f"unsafe symlink in archive: {raw_name!r}")
            resolved_link = (target.parent / PurePosixPath(link_target)).resolve(strict=False)
            if not resolved_link.is_relative_to(dest_resolved):
                raise FetchError(f"unsafe symlink in archive: {raw_name!r}")


def _unpack_zip(zip_path: Path, dest_dir: Path, program_relpath: str) -> None:
    """Safely unpack zip_path into dest_dir, keeping POSIX exec bits and macOS symlinks."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(zip_path, "r") as zf:
        _validate_archive_members(zf, dest_dir)
        if sys.platform == "darwin":
            proc = subprocess.run(
                ["ditto", "-xk", str(zip_path), str(dest_dir)],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip()
                raise FetchError(f"ditto failed to unpack Brave archive: {detail}")
            return

        for info in zf.infolist():
            norm = info.filename.replace("\\", "/")
            parts = PurePosixPath(norm).parts
            if not parts:
                continue
            _stop_if_cancelled()
            target = dest_dir / PurePosixPath(*parts)
            unix_mode = (info.external_attr >> 16) & 0o177777
            file_type = unix_mode & 0o170000
            perm_bits = unix_mode & 0o777

            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                if os.name != "nt" and perm_bits:
                    os.chmod(target, perm_bits | 0o700)
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            if os.name != "nt" and file_type == stat.S_IFLNK:
                link_target = zf.read(info).decode("utf-8", errors="surrogateescape")
                if target.exists() or target.is_symlink():
                    target.unlink()
                os.symlink(link_target, target)
                continue

            with zf.open(info, "r") as src, target.open("wb") as dst:
                shutil.copyfileobj(src, dst, CHUNK_SIZE)
            if os.name != "nt" and perm_bits:
                os.chmod(target, perm_bits | 0o600)

    program = dest_dir / PurePosixPath(program_relpath)
    if os.name != "nt" and program.is_file() and not os.access(program, os.X_OK):
        os.chmod(program, 0o755)


def _write_marker(
    directory: Path,
    *,
    version: str,
    program_relpath: str,
    platform_key: str,
    sha256: str,
    installed_at: float | None = None,
) -> None:
    """Atomically write the Brave completion marker inside directory."""
    payload = {
        "version": version,
        "installed_at": time.time() if installed_at is None else installed_at,
        "program": program_relpath,
        "platform": platform_key,
        "sha256": sha256,
    }
    marker = directory / MARKER_FILENAME
    tmp = directory / f".{MARKER_FILENAME}.{os.getpid()}.tmp"
    tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, marker)


def _is_copy_running(copy: _ManagedCopy) -> bool:
    """Return True if an executable inside copy.directory appears to be running."""
    if sys.platform == "win32":
        if not copy.program.exists():
            return False
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        kernel32.CreateFileW.restype = ctypes.c_void_p
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        generic_write = 0x40000000
        open_existing = 3
        invalid_handle = ctypes.c_void_p(-1).value
        handle = kernel32.CreateFileW(
            str(copy.program),
            generic_write,
            0,
            None,
            open_existing,
            0,
            None,
        )
        if handle == invalid_handle:
            return ctypes.get_last_error() in (5, 32)
        kernel32.CloseHandle(handle)
        return False

    if sys.platform.startswith("linux"):
        prefix = str(copy.directory.resolve())
        proc_dir = Path("/proc")
        if not proc_dir.is_dir():
            return False
        with suppress(OSError):
            for entry in os.scandir(proc_dir):
                if not entry.name.isdigit():
                    continue
                with suppress(OSError):
                    try:
                        exe = os.readlink(f"{entry.path}/exe")
                    except OSError:
                        # Only the command line of another user's process is readable.
                        line = Path(entry.path, "cmdline").read_bytes()
                        exe = line.partition(b"\0")[0].decode("utf-8", errors="replace")
                    if exe == prefix or exe.startswith(prefix + "/"):
                        return True
        return False

    if sys.platform == "darwin":
        prefix = str(copy.directory.resolve())
        try:
            proc = subprocess.run(
                ["ps", "-axww", "-o", "command="],
                capture_output=True,
                text=True,
                check=False,
                timeout=_LOOK_UP_LIMIT,
            )
        except (OSError, subprocess.SubprocessError):
            return True
        return f"{prefix}/" in proc.stdout
    return False


def _cleanup_temp_rests(browsers_dir: Path) -> None:
    """Remove leftover temporary download or unpack files from interrupted installs."""
    if not browsers_dir.is_dir():
        return
    try:
        entries = list(os.scandir(browsers_dir))
    except OSError:
        return
    for entry in entries:
        if not entry.name.startswith(".tmp-"):
            continue
        path = Path(entry.path)
        if entry.is_dir(follow_symlinks=False):
            shutil.rmtree(path, ignore_errors=True)
        else:
            with suppress(OSError):
                path.unlink()


def _cleanup_old_copies(browsers_dir: Path, *, keep: Path) -> None:
    """Remove older non-running Brave copies while keeping the active copy intact."""
    if not browsers_dir.is_dir():
        return
    keep_resolved = keep.resolve(strict=False)
    try:
        entries = list(os.scandir(browsers_dir))
    except OSError:
        return
    for entry in entries:
        if not entry.name.startswith("brave-") or not entry.is_dir(follow_symlinks=False):
            continue
        path = Path(entry.path)
        if path.resolve(strict=False) == keep_resolved:
            continue
        copy = _read_copy(path)
        if copy is not None and _is_copy_running(copy):
            continue
        trash = browsers_dir / f".tmp-old-{entry.name}-{os.getpid()}-{secrets.token_hex(3)}"
        try:
            os.rename(path, trash)
        except OSError:
            continue
        shutil.rmtree(trash, ignore_errors=True)


def install_brave(
    messages: Messages | None = None,
    *,
    base_url: str | None = None,
    versions_url: str | None = None,
    release_notes_url: str | None = None,
    timeout: float = STALL_TIMEOUT,
    force: bool = False,
) -> str:
    """Download, verify by SHA-256, unpack, and publish the newest stable Brave ZIP."""
    msg = messages if messages is not None else Messages()
    spec = _platform_spec()
    browsers_dir = _browsers_dir()

    releases_base = (base_url or RELEASES_BASE_URL).rstrip("/")
    custom_releases = base_url is not None or releases_base != _DEFAULT_RELEASES_BASE_URL
    if versions_url is not None:
        eff_versions: str | None = versions_url
    elif not custom_releases or VERSIONS_BASE_URL != _DEFAULT_VERSIONS_BASE_URL:
        eff_versions = VERSIONS_BASE_URL
    else:
        eff_versions = None
    if release_notes_url is not None:
        eff_notes: str | None = release_notes_url
    elif not custom_releases or RELEASE_NOTES_URL != _DEFAULT_RELEASE_NOTES_URL:
        eff_notes = RELEASE_NOTES_URL
    else:
        eff_notes = None

    with _install_lock(browsers_dir):
        _cleanup_temp_rests(browsers_dir)
        existing = _list_managed_copies(browsers_dir)
        if existing and not force:
            newest = existing[0]
            if time.time() - newest.installed_at < RENEW_AFTER_SECONDS:
                return str(newest.program)

        host = _host_label(releases_base)
        with msg.step(f"Checking latest Brave release on {host}", important=True) as step:
            version, asset, expected_sha = _resolve_release(
                spec, releases_base, eff_versions, eff_notes, timeout
            )
            step.done(f"Found Brave {version}")

        final_dir = browsers_dir / f"brave-{version}"
        already = _read_copy(final_dir)
        if already is not None and not force:
            _write_marker(
                final_dir,
                version=version,
                program_relpath=spec.program_relpath,
                platform_key=spec.key,
                sha256=expected_sha,
            )
            _cleanup_old_copies(browsers_dir, keep=final_dir)
            return str(already.program)

        token = f"{os.getpid()}-{secrets.token_hex(4)}"
        part_path = browsers_dir / f".tmp-{asset}.{token}.part"
        unpack_dir = browsers_dir / f".tmp-unpack-{version}-{token}"
        zip_url = f"{releases_base}/download/v{version}/{asset}"

        try:
            _download_with_resume(
                zip_url,
                part_path,
                label=f"Downloading Brave {version} ({host})",
                messages=msg,
                timeout=timeout,
            )
            with msg.step(f"Verifying Brave {version} checksum", important=True) as step:
                actual_sha = _sha256_file(part_path)
                if not hmac.compare_digest(actual_sha, expected_sha):
                    part_path.unlink(missing_ok=True)
                    step.failed(f"Brave {version} checksum mismatch")
                    raise FetchError(
                        f"SHA-256 mismatch for {asset}: expected {expected_sha}, got {actual_sha}"
                    )
                step.done(f"Verified Brave {version} checksum")

            with msg.step(f"Unpacking Brave {version}", important=True) as step:
                _unpack_zip(part_path, unpack_dir, spec.program_relpath)
                program = unpack_dir / PurePosixPath(spec.program_relpath)
                if not program.is_file():
                    raise FetchError(
                        f"Brave archive did not contain expected binary {spec.program_relpath!r}"
                    )
                _write_marker(
                    unpack_dir,
                    version=version,
                    program_relpath=spec.program_relpath,
                    platform_key=spec.key,
                    sha256=expected_sha,
                )
                part_path.unlink(missing_ok=True)
                if final_dir.exists():
                    stale = browsers_dir / f".tmp-stale-{version}-{token}"
                    os.rename(final_dir, stale)
                    shutil.rmtree(stale, ignore_errors=True)
                os.rename(unpack_dir, final_dir)
                step.done(f"Brave {version} ready")
        except BaseException:
            with suppress(OSError):
                part_path.unlink(missing_ok=True)
            shutil.rmtree(unpack_dir, ignore_errors=True)
            raise

        _cleanup_old_copies(browsers_dir, keep=final_dir)
        return str(final_dir / PurePosixPath(spec.program_relpath))


def _update_state_path() -> Path:
    """Return path storing the last failed renewal timestamp."""
    return _browsers_dir() / UPDATE_STATE_FILENAME


def _last_renew_failure() -> float:
    """Return epoch timestamp of last failed renewal, or 0.0 if none."""
    path = _update_state_path()
    if not path.is_file():
        return 0.0
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        val = data.get("failed_at", 0.0) if isinstance(data, dict) else 0.0
        return float(val) if isinstance(val, (int, float)) else 0.0
    except (OSError, ValueError):
        return 0.0


def _record_renew_failure(now: float) -> None:
    """Record a failed renewal attempt so retries wait at least one day."""
    path = _update_state_path()
    with suppress(OSError):
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps({"failed_at": now}) + "\n", encoding="utf-8")
        os.replace(tmp, path)


def _clear_renew_failure() -> None:
    """Remove recorded renewal failure after a successful refresh."""
    with suppress(OSError):
        _update_state_path().unlink(missing_ok=True)


def _maybe_renew_brave(copy: _ManagedCopy, messages: Messages) -> str:
    """Renew a managed Brave copy older than 21 days; on failure keep the old copy."""
    now = time.time()
    if now - copy.installed_at < RENEW_AFTER_SECONDS:
        return str(copy.program)
    if _no_download():
        return str(copy.program)
    if now - _last_renew_failure() < RETRY_RENEW_AFTER_SECONDS:
        return str(copy.program)
    try:
        updated = install_brave(messages)
    except _Cancelled:
        raise
    except Exception:
        _record_renew_failure(now)
        return str(copy.program)
    _clear_renew_failure()
    return updated


def _detect_pkg_manager() -> str | None:
    """Detect the active Linux system package manager."""
    for name, binary in (
        ("apt", "apt-get"),
        ("dnf", "dnf"),
        ("yum", "yum"),
        ("pacman", "pacman"),
        ("zypper", "zypper"),
    ):
        if shutil.which(binary) is not None:
            return name
    return None


def _prefer_t64_from_os_release() -> bool:
    """Return True on Debian 13+ or Ubuntu 24.04+ when apt cache is empty."""
    path = Path("/etc/os-release")
    if not path.is_file():
        return False
    info: dict[str, str] = {}
    with suppress(OSError):
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            key, sep, val = line.partition("=")
            if sep:
                info[key.strip()] = val.strip().strip('"').strip("'").lower()
    distro = info.get("id", "")
    ver = parse_version_tuple(info.get("version_id", ""))
    codename = info.get("version_codename", "")
    if distro == "ubuntu" and ver >= (24, 4):
        return True
    if distro == "debian" and (ver >= (13,) or codename in ("trixie", "forky", "sid")):
        return True
    return False


def _package_exists(pkg_manager: str, package: str) -> bool | None:
    """Return True if package exists in repos, False if absent, None if probe unavailable."""
    commands: dict[str, list[str]] = {
        "apt": ["apt-cache", "show", package],
        "dnf": ["dnf", "info", package],
        "yum": ["yum", "info", package],
        "pacman": ["pacman", "-Si", package],
        "zypper": ["zypper", "info", package],
    }
    cmd = commands.get(pkg_manager)
    if not cmd or shutil.which(cmd[0]) is None:
        return None
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, check=False, timeout=_LOOK_UP_LIMIT
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode == 0 and proc.stdout.strip():
        return True
    return False


def _pick_package(pkg_manager: str, candidates: tuple[str, ...]) -> str:
    """Select the first installable package name from candidates for pkg_manager."""
    if len(candidates) == 1:
        return candidates[0]
    for candidate in candidates:
        found = _package_exists(pkg_manager, candidate)
        if found is True:
            return candidate
    if pkg_manager == "apt" and any(c.endswith("t64") for c in candidates):
        if _prefer_t64_from_os_release():
            return next(c for c in candidates if c.endswith("t64"))
        return next((c for c in candidates if not c.endswith("t64")), candidates[0])
    return candidates[0]


def _has_any_linux_fonts() -> bool:
    """Return True if the Linux host has at least one font installed."""
    if shutil.which("fc-list") is not None:
        with suppress(OSError):
            proc = subprocess.run(
                ["fc-list", ":", "family"],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                return bool(proc.stdout.strip())
    for directory in _FONT_DIRS:
        if not directory.is_dir():
            continue
        with suppress(OSError):
            for root, _dirs, files in os.walk(directory):
                for name in files:
                    if Path(name).suffix.lower() in _FONT_EXTENSIONS:
                        return True
    return False


def _lib_key(so_name: str) -> str:
    """Normalize a shared library name like libasound.so.2 to libasound.so."""
    idx = so_name.find(".so")
    return so_name[: idx + 3] if idx != -1 else so_name


def missing_linux_parts(program: str | Path) -> list[str]:
    """Return the packages of this Linux that the browser still needs to start."""
    if not sys.platform.startswith("linux"):
        return []
    pkg_manager = _detect_pkg_manager() or "apt"
    map_key = "dnf" if pkg_manager == "yum" else pkg_manager
    lib_table = _LINUX_LIB_PACKAGES.get(map_key, _LINUX_LIB_PACKAGES["apt"])

    parts: list[str] = []

    def _add(pkg: str) -> None:
        """Append package once while preserving discovery order."""
        if pkg and pkg not in parts:
            parts.append(pkg)

    if shutil.which("ldd") is not None:
        with suppress(OSError):
            proc = subprocess.run(
                ["ldd", str(program)],
                capture_output=True,
                text=True,
                check=False,
            )
            output = proc.stdout or ""
            for line in output.splitlines():
                match = _LDD_MISSING_RE.match(line)
                if not match:
                    continue
                so_name = match.group(1)
                candidates = lib_table.get(so_name) or lib_table.get(_lib_key(so_name))
                if candidates:
                    _add(_pick_package(pkg_manager, candidates))
                elif pkg_manager in ("dnf", "yum"):
                    _add(f"{so_name}()(64bit)")
                else:
                    _add(so_name)

    if not _has_any_linux_fonts():
        font_candidates = _LINUX_FONT_PACKAGES.get(pkg_manager, ("fonts-liberation",))
        _add(_pick_package(pkg_manager, font_candidates))

    return parts


def _linux_install_command_text(pkg_manager: str | None, parts: Sequence[str]) -> str:
    """Build the exact one-line manual install command for this Linux distribution."""
    joined = " ".join(parts)
    if pkg_manager == "apt":
        return f"sudo apt-get update && sudo apt-get install -y --no-install-recommends {joined}"
    if pkg_manager == "dnf":
        return f"sudo dnf install -y {joined}"
    if pkg_manager == "yum":
        return f"sudo yum install -y {joined}"
    if pkg_manager == "pacman":
        return f"sudo pacman -Sy --noconfirm {joined}"
    if pkg_manager == "zypper":
        return f"sudo zypper --non-interactive install --no-recommends {joined}"
    return f"install the required system packages: {joined}"


def _run_installer(cmd: list[str], **options: Any) -> subprocess.CompletedProcess[str]:
    """Run a package manager to its end; stopping it halfway would leave a broken system."""
    return subprocess.run(
        cmd, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False,
        timeout=_INSTALL_LIMIT, **options,
    )


def install_linux_parts(parts: Sequence[str], messages: Messages | None = None) -> None:
    """Install missing Linux packages as root, or raise EngineUnavailable with exact command."""
    items = [p for p in parts if p]
    if not items:
        return
    msg = messages if messages is not None else Messages()
    pkg_manager = _detect_pkg_manager()
    one_liner = _linux_install_command_text(pkg_manager, items)

    if _no_download():
        raise BrowserUnavailable(
            f"the browser needs system packages and STEALTHPLEX_NO_DOWNLOAD is set; "
            f"run:\n  {one_liner}"
        )

    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    if not is_root:
        raise BrowserUnavailable(
            "the browser needs system packages, which only an administrator can install; "
            f"run:\n  {one_liner}"
        )

    if pkg_manager is None:
        raise BrowserUnavailable(
            f"no supported Linux package manager found; {one_liner}",
        )

    with (
        _install_lock(_browsers_dir()),
        msg.step(f"Installing {len(items)} system packages", important=True) as step,
    ):
        if pkg_manager == "apt":
            env = dict(os.environ)
            env["DEBIAN_FRONTEND"] = "noninteractive"
            # One broken source of the user must not stop the rest, so the result is ignored.
            update = ["apt-get", "update"]
            _run_installer(update, env=env)
            resolved = [
                _pick_package("apt", _APT_T64_MAP[p]) if p in _APT_T64_MAP else p
                for p in items
            ]
            cmd = ["apt-get", "install", "-y", "--no-install-recommends", *resolved]
            res = _run_installer(cmd, env=env)
        elif pkg_manager == "dnf":
            res = _run_installer(["dnf", "install", "-y", *items])
        elif pkg_manager == "yum":
            res = _run_installer(["yum", "install", "-y", *items])
        elif pkg_manager == "pacman":
            res = _run_installer(["pacman", "-Sy", "--noconfirm", *items])
        else:
            res = _run_installer(
                ["zypper", "--non-interactive", "install", "--no-recommends", *items]
            )

        if res.returncode != 0:
            detail = (res.stderr or res.stdout or "").strip()[-400:]
            step.failed("Linux package install failed")
            raise BrowserUnavailable(
                f"package install failed (exit {res.returncode}): {detail}; run:\n  {one_liner}"
            )
        step.done(f"Installed {len(items)} system packages")


def ensure_browser(messages: Messages | None = None, *, window: bool = True) -> None:
    """Make sure a browser can start; the first call may set one up, later ones cost nothing.

    Without ``window`` a hidden browser is enough, and then Chrome is as good as Brave.
    """
    key = (stealthplex_home(), window)
    if _is_checked(key):
        return
    while not _SETUP_LOCK.acquire(timeout=0.1):
        _stop_if_cancelled()
    try:
        if _is_checked(key):
            return
        msg = messages if messages is not None else Messages()
        try:
            _set_up(msg, window)
        except _Cancelled:
            raise
        except (StealthPlexError, OSError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
            _CHECKED[key] = (time.monotonic() + _TRY_AGAIN_AFTER, str(exc))
            msg.say(f"The browser is not ready: {exc}")
            raise BrowserUnavailable(str(exc)) from exc
        _CHECKED[key] = (time.monotonic() + _CHECK_AGAIN_AFTER, None)
    finally:
        _SETUP_LOCK.release()


def _is_checked(key: tuple[Path, bool]) -> bool:
    """True if a browser is ready; raises again what went wrong a short time ago."""
    until, problem = _CHECKED.get(key, (0.0, None))
    if time.monotonic() >= until:
        return False
    if problem is not None:
        raise BrowserUnavailable(problem)
    return True


def _set_up(msg: Messages, window: bool) -> None:
    """Find a browser or download one; on Linux also what it needs to open a window."""
    linux = sys.platform.startswith("linux")
    program = installed_brave()
    # On Linux servers Cloudflare lets Brave pass, but not Chrome.
    if program is None and has_chrome() and not (linux and window):
        return
    if program is None:
        copies = _list_managed_copies()
        if copies:
            program = _maybe_renew_brave(copies[0], msg)
    if program is None:
        try:
            if _no_download():
                raise BrowserUnavailable(
                    "there is no Brave or Chrome and STEALTHPLEX_NO_DOWNLOAD is set; "
                    "install one of them"
                )
            program = install_brave(msg)
        except _Cancelled:
            raise
        except (StealthPlexError, OSError, zipfile.BadZipFile) as exc:
            if not has_chrome():
                raise
            msg.say(f"Brave could not be set up, going on with Chrome: {exc}")
            return
    if linux:
        install_linux_parts(missing_linux_parts(program), msg)
