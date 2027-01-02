"""Explicit CLI installer and status reporting for StealthPlex engines."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib import metadata as _metadata
from importlib.util import find_spec
from pathlib import Path
from typing import Any

from StealthPlex.browsers import has_chrome, installed_brave
from StealthPlex.engines.camoucat.engine import (
    camoucat_marker_path,
    current_env_camoucat_version,
    is_valid_camoucat_version,
    managed_camoucat_dir,
    managed_camoucat_python,
    managed_env_camoucat_version,
)
from StealthPlex.exceptions import BrowserUnavailable
from StealthPlex.progress import Messages
from StealthPlex.provision import ensure_browser, find_managed_brave

_UPGRADE = "pip install --upgrade StealthPlex"
CAMOUCAT_PACKAGE_SPEC = "camoucat>=0.5.13"
CAMOUCAT_DOWNLOAD_BYTES = 1_750_000_000
CAMOUCAT_UNPACKED_BYTES = 3_500_000_000
DISK_MARGIN_BYTES = 1_000_000_000
CAMOUCAT_REQUIRED_BYTES = (
    CAMOUCAT_DOWNLOAD_BYTES + CAMOUCAT_UNPACKED_BYTES + DISK_MARGIN_BYTES
)


@dataclass(frozen=True, slots=True)
class EngineStatus:
    """One engine's installation status line for ``StealthPlex status``."""

    engine: str
    installed: bool
    version: str | None
    install_command: str

    def format_line(self) -> str:
        """Render one concise status line for CLI output."""
        state = "installed" if self.installed else "not installed"
        ver = self.version if self.installed and self.version else "-"
        hint = "" if self.installed else f"install: {self.install_command}"
        return f"{self.engine:<14} {state:<14} {ver:<12} {hint}".rstrip()


def format_gb(num_bytes: int) -> str:
    """Format a byte count as gigabytes with two decimal places."""
    return f"{num_bytes / 1_000_000_000:.2f} GB"


def camoucat_cache_dir() -> Path:
    """Return the platform cache directory where Camoucat unpacks its browser."""
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")
        root = Path(base) if base else Path.home() / "AppData" / "Local"
        return root / "camoucat" / "camoucat" / "Cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "camoucat"
    xdg = os.environ.get("XDG_CACHE_HOME", "").strip()
    root = Path(xdg).expanduser() if xdg else Path.home() / ".cache"
    return root / "camoucat"


def _existing_ancestor(path: Path) -> Path:
    """Walk up to the nearest existing ancestor for disk usage queries."""
    probe = path.expanduser()
    try:
        probe = probe.resolve(strict=False)
    except OSError:
        pass
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    return probe


def check_disk_space(
    path: Path,
    *,
    required_bytes: int = CAMOUCAT_REQUIRED_BYTES,
    usage_fn: Callable[[Path], Any] = shutil.disk_usage,
) -> tuple[bool, int, int]:
    """Check whether path's filesystem has at least required_bytes free."""
    probe = _existing_ancestor(path)
    free_bytes = int(usage_fn(probe).free)
    return free_bytes >= required_bytes, free_bytes, required_bytes


def _write_camoucat_marker(version: str, env_dir: Path | None = None) -> Path:
    """Atomically write the managed Camoucat install marker file."""
    marker = camoucat_marker_path(env_dir)
    marker.parent.mkdir(parents=True, exist_ok=True)
    tmp = marker.with_name(f".{marker.name}.{os.getpid()}.tmp")
    payload = json.dumps({"engine": "camoucat", "version": version}, indent=2) + "\n"
    tmp.write_text(payload, encoding="utf-8")
    os.replace(tmp, marker)
    return marker


def _run_step(
    cmd: Sequence[str],
    *,
    env: dict[str, str] | None = None,
    capture_output: bool = False,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> subprocess.CompletedProcess[str]:
    """Execute one installer subprocess command."""
    return run_fn(
        list(cmd),
        env=env,
        text=True,
        capture_output=capture_output,
        check=False,
    )


def _query_env_camoucat_version(
    python_exe: Path,
    *,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> str | None:
    """Read the installed camoucat distribution version inside python_exe."""
    proc = _run_step(
        [
            str(python_exe),
            "-c",
            "import importlib.metadata as m; print(m.version('camoucat'))",
        ],
        capture_output=True,
        run_fn=run_fn,
    )
    if proc.returncode != 0:
        return None
    ver = (proc.stdout or "").strip().splitlines()
    return ver[-1].strip() if ver else None


def install_camoucat(
    *,
    usage_fn: Callable[[Path], Any] = shutil.disk_usage,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    which_fn: Callable[[str], str | None] = shutil.which,
) -> int:
    """Create managed Camoucat venv, install camoucat>=0.5.13, and fetch browser."""
    env_dir = managed_camoucat_dir()
    cache_dir = camoucat_cache_dir()
    temp_dir = Path(tempfile.gettempdir())

    print(
        f"Camoucat browser download: ~{format_gb(CAMOUCAT_DOWNLOAD_BYTES)} archive, "
        f"~{format_gb(CAMOUCAT_UNPACKED_BYTES)} unpacked "
        f"(requires {format_gb(CAMOUCAT_REQUIRED_BYTES)} free including "
        f"{format_gb(DISK_MARGIN_BYTES)} headroom)."
    )

    for label, target in (
        ("cache", cache_dir),
        ("temp", temp_dir),
        ("env", env_dir),
    ):
        ok, free_bytes, required_bytes = check_disk_space(
            target,
            required_bytes=CAMOUCAT_REQUIRED_BYTES,
            usage_fn=usage_fn,
        )
        if not ok:
            print(
                f"Error: insufficient disk space on {label} path {target}: "
                f"{format_gb(free_bytes)} free, need at least {format_gb(required_bytes)}."
            )
            return 1

    uv_bin = which_fn("uv")
    python_exe = managed_camoucat_python(env_dir)

    if not python_exe.is_file():
        env_dir.parent.mkdir(parents=True, exist_ok=True)
        venv_cmd = (
            [uv_bin, "venv", "--python", sys.executable, str(env_dir)]
            if uv_bin
            else [sys.executable, "-m", "venv", str(env_dir)]
        )
        res = _run_step(venv_cmd, run_fn=run_fn)
        if res.returncode != 0:
            print(f"Error: failed to create Camoucat venv at {env_dir} (exit={res.returncode}).")
            return 1

    install_cmd = (
        [uv_bin, "pip", "install", "--upgrade", "--python", str(python_exe), CAMOUCAT_PACKAGE_SPEC]
        if uv_bin
        else [str(python_exe), "-m", "pip", "install", "--upgrade", CAMOUCAT_PACKAGE_SPEC]
    )
    res = _run_step(install_cmd, run_fn=run_fn)
    if res.returncode != 0:
        print(f"Error: failed to install {CAMOUCAT_PACKAGE_SPEC} (exit={res.returncode}).")
        return 1

    version = _query_env_camoucat_version(python_exe, run_fn=run_fn)
    if not is_valid_camoucat_version(version):
        print(
            f"Error: installed camoucat version {version!r} is below 0.5 "
            f"(placeholder package); installation aborted."
        )
        return 1

    fetch_res = _run_step([str(python_exe), "-m", "camoucat", "fetch"], run_fn=run_fn)
    if fetch_res.returncode != 0:
        print(f"Error: camoucat browser download failed (exit={fetch_res.returncode}).")
        return 1

    assert version is not None
    _write_camoucat_marker(version, env_dir)
    print(f"Installed camoucat {version} in {env_dir} (cache: {cache_dir}).")
    return 0


def install_browser() -> int:
    """Set up the browser now, so that no request has to wait for it."""
    try:
        ensure_browser(Messages(True))
    except BrowserUnavailable:
        # The messages have said what is missing.
        return 1
    print(f"Ready. {browser_line()}")
    return 0


def install_scrapling(
    *,
    run_fn: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    platform_name: str | None = None,
) -> int:
    """Install Patchright Chromium for Scrapling without deleting other browsers."""
    if find_spec("patchright") is None:
        print("Error: patchright is missing; run: pip install --upgrade StealthPlex")
        return 1

    env = dict(os.environ)
    env["PLAYWRIGHT_SKIP_BROWSER_GC"] = "1"
    res = _run_step(
        [sys.executable, "-m", "patchright", "install", "chromium"],
        env=env,
        run_fn=run_fn,
    )
    if res.returncode != 0:
        print(f"Error: patchright chromium install failed (exit={res.returncode}).")
        return 1

    plat = platform_name or sys.platform
    if plat.startswith("linux"):
        print(
            "If system libraries are missing on Linux, run manually: "
            f"sudo {sys.executable} -m patchright install-deps chromium"
        )
    print("Installed Scrapling Chromium browser (PLAYWRIGHT_SKIP_BROWSER_GC=1).")
    return 0


def _dist_version(
    dist_name: str, module_names: tuple[str, ...]
) -> tuple[bool, str | None]:
    """Return (installed, version) quickly without importing the package."""
    for module_name in module_names:
        try:
            present = find_spec(module_name) is not None
        except (ImportError, ValueError):
            present = False
        if not present:
            return False, None
    try:
        return True, _metadata.version(dist_name)
    except _metadata.PackageNotFoundError:
        return True, None


def collect_status() -> list[EngineStatus]:
    """Gather fast install status for every StealthPlex engine."""
    specs = (
        ("curl_cffi", "curl-cffi", ("curl_cffi",), _UPGRADE),
        ("wreq", "wreq", ("wreq",), _UPGRADE),
        (
            "cloudscraper",
            "cloudscraper",
            ("cloudscraper",),
            "pip install StealthPlex[cloudscraper]",
        ),
        (
            "scrapling",
            "scrapling",
            ("scrapling", "patchright"),
            _UPGRADE,
        ),
        ("seleniumbase", "seleniumbase", ("seleniumbase",), _UPGRADE),
    )
    rows: list[EngineStatus] = []
    for engine_id, dist_name, mod_names, cmd in specs:
        ok, ver = _dist_version(dist_name, mod_names)
        rows.append(EngineStatus(engine_id, ok, ver, cmd))

    camoucat_ver = current_env_camoucat_version() or managed_env_camoucat_version()
    rows.append(
        EngineStatus(
            engine="camoucat",
            installed=camoucat_ver is not None,
            version=camoucat_ver,
            install_command="python -m StealthPlex install camoucat",
        )
    )
    return rows


def browser_line() -> str:
    """Name the browsers found on this machine, and say how to get the right one."""
    places = (
        ("Chrome", has_chrome()),
        ("Brave", installed_brave()),
        ("Brave set up by StealthPlex", find_managed_brave()),
    )
    found = [name for name, there in places if there]
    line = f"Browsers: {', '.join(found) or 'none'}"
    if not found or (sys.platform.startswith("linux") and found == ["Chrome"]):
        line += " (Brave is set up when a site needs it, or now: python -m StealthPlex install)"
    return line


def cmd_status() -> int:
    """Print one status line per StealthPlex engine and the browsers found."""
    for row in collect_status():
        print(row.format_line())
    print(browser_line())
    return 0
