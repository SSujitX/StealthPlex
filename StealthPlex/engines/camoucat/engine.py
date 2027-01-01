"""Camoucat isolated-process browser engine adapter for StealthPlex."""

from __future__ import annotations

import json as json_module
import os
import re
import signal
import subprocess
import sys
from contextlib import suppress
from importlib import metadata as _metadata
from importlib.util import find_spec
from pathlib import Path
from typing import Any

from StealthPlex.browsers import with_params
from StealthPlex.cookies import cookies_from_browser, domain_matches, host_of, request_cookies
from StealthPlex.exceptions import EngineUnavailable, FetchError
from StealthPlex.identity import Cookie, Identity
from StealthPlex.network import redact
from StealthPlex.response import Response
from StealthPlex.types import EngineId, EngineKind

RESULT_PREFIX = "STEALTHPLEX_RESULT "
MIN_CAMOUCAT_VERSION: tuple[int, int] = (0, 5)
MARKER_FILENAME = ".stealthplex_camoucat.json"
START_TIME = 30.0
_WORKER_SCRIPT = Path(__file__).with_name("worker.py")


def stealthplex_home() -> Path:
    """Return StealthPlex state directory, honoring STEALTHPLEX_HOME."""
    override = os.environ.get("STEALTHPLEX_HOME", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".stealthplex"


def managed_camoucat_dir() -> Path:
    """Return path to the managed isolated Camoucat virtual environment."""
    return stealthplex_home() / "envs" / "camoucat"


def managed_camoucat_python(env_dir: Path | None = None) -> Path:
    """Return Python executable path inside the managed Camoucat venv."""
    base = env_dir or managed_camoucat_dir()
    if sys.platform == "win32":
        return base / "Scripts" / "python.exe"
    return base / "bin" / "python"


def camoucat_marker_path(env_dir: Path | None = None) -> Path:
    """Return marker JSON file path recording a verified Camoucat install."""
    return (env_dir or managed_camoucat_dir()) / MARKER_FILENAME


def parse_version_tuple(raw: str | None) -> tuple[int, ...]:
    """Parse leading numeric version components such as '0.5.13' into ints."""
    if not raw:
        return ()
    core = re.split(r"(?<=\d)(?:[-+]|(?:a|b|rc|dev|\.dev|\.post)\d*)", raw.strip(), maxsplit=1)[0]
    parts: list[int] = []
    for segment in core.split("."):
        if segment.isdigit():
            parts.append(int(segment))
        else:
            break
    return tuple(parts)


def is_valid_camoucat_version(raw: str | None) -> bool:
    """Return True only for real Camoucat releases (>= 0.5, not 0.0.0)."""
    parsed = parse_version_tuple(raw)
    if len(parsed) < 2:
        return False
    return (parsed[0], parsed[1]) >= MIN_CAMOUCAT_VERSION


def read_camoucat_marker(env_dir: Path | None = None) -> str | None:
    """Read validated Camoucat version from the managed install marker file."""
    marker = camoucat_marker_path(env_dir)
    if not marker.is_file():
        return None
    try:
        data = json_module.loads(marker.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    version = data.get("version")
    if isinstance(version, str) and is_valid_camoucat_version(version):
        return version
    return None


def current_env_camoucat_version() -> str | None:
    """Return real Camoucat version in the current Python env, or None."""
    try:
        if find_spec("camoucat") is None:
            return None
        ver = _metadata.version("camoucat")
    except (ImportError, ValueError, _metadata.PackageNotFoundError):
        return None
    return ver if is_valid_camoucat_version(ver) else None


def managed_env_camoucat_version(env_dir: Path | None = None) -> str | None:
    """Return validated Camoucat version in the managed venv, or None."""
    python_path = managed_camoucat_python(env_dir)
    if not python_path.is_file():
        return None
    return read_camoucat_marker(env_dir)


def resolve_camoucat_python() -> str | None:
    """Pick current Python if real Camoucat is there, else the managed venv."""
    if current_env_camoucat_version() is not None:
        return sys.executable
    if managed_env_camoucat_version() is not None:
        return str(managed_camoucat_python())
    return None


def _kill_process_tree(process: subprocess.Popen[bytes]) -> None:
    """Stop the worker and every browser process it started."""
    if sys.platform == "win32":
        if process.poll() is None:
            command = ["taskkill", "/PID", str(process.pid), "/T", "/F"]
            with suppress(OSError, subprocess.TimeoutExpired):
                subprocess.run(command, capture_output=True, check=False, timeout=10)
            process.kill()
        return
    with suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, signal.SIGKILL)


def _job_cookies(url: str, cookies: dict[str, str] | None, known: tuple[Cookie, ...]) -> list[Any]:
    """Convert cookies to the form Playwright takes, each on its own domain."""
    found: list[dict[str, Any]] = []
    for cookie in (*known, *request_cookies(url, cookies)):
        record: dict[str, Any] = {
            "name": cookie.name,
            "value": cookie.value,
            "domain": cookie.domain if cookie.host_only else f".{cookie.domain}",
            "path": cookie.path,
            "secure": cookie.secure,
        }
        if cookie.expires:
            record["expires"] = cookie.expires
        found.append(record)
    return found


class CamoucatEngine:
    """Camoucat browser engine adapter running in an isolated subprocess."""

    def __init__(
        self,
        *,
        worker_script: Path | None = None,
        python_executable: str | None = None,
        start_time: float = START_TIME,
    ) -> None:
        """Initialize adapter with optional custom worker or Python path."""
        self._worker_script = worker_script or _WORKER_SCRIPT
        self._python_executable = python_executable
        self._start_time = start_time

    @property
    def id(self) -> EngineId:
        """Return engine identifier camoucat."""
        return "camoucat"

    @property
    def kind(self) -> EngineKind:
        """Return engine kind browser."""
        return "browser"

    def installed(self) -> bool:
        """Return True quickly when a valid Camoucat environment is ready."""
        return (self._python_executable or resolve_camoucat_python()) is not None

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json: Any = None,
        timeout: float | None = None,
        proxy: str | None = None,
        cookie_list: tuple[Cookie, ...] = (),
        identity: Identity | None = None,
        headless: bool | str | None = None,
        solve_cloudflare: bool = True,
        **kwargs: Any,
    ) -> Response:
        """Fetch URL in Camoucat and pass the challenge; browser-based, GET/HEAD only."""
        if method.upper() not in ("GET", "HEAD"):
            raise NotImplementedError(f"camoucat is browser-based; {method.upper()} not supported")
        python = self._python_executable or resolve_camoucat_python()
        if python is None:
            raise EngineUnavailable("camoucat", "run: python -m StealthPlex install camoucat")
        target = with_params(url, params)
        seconds = timeout or 60.0
        job = {
            "url": target,
            "proxy": proxy,
            "cookies": _job_cookies(url, cookies, cookie_list),
            "timeout": seconds,
            "headless": headless,
            "solve": solve_cloudflare,
        }
        result = self._run_worker(python, job, seconds + self._start_time)
        if not result.get("ok"):
            raise FetchError(f"camoucat: {redact(str(result.get('error')), proxy)}")
        html = str(result["html"])
        final_url = str(result["url"])
        found = cookies_from_browser(result["cookies"])
        host = host_of(final_url)
        return Response(
            status_code=int(result["status"]) or 200,
            headers=dict(result["headers"]),
            content=html.encode("utf-8", errors="replace"),
            text=html,
            url=final_url,
            cookies={c.name: c.value for c in found if domain_matches(host, c.domain)},
            engine=self.id,
            handle=None,
            attempts=(self.id,),
            identity=Identity(str(result["user_agent"])),
            cookie_list=found,
        )

    def _run_worker(self, python: str, job: dict[str, Any], limit: float) -> dict[str, Any]:
        """Run one job in the worker process; kills the whole process tree when it hangs."""
        options: dict[str, Any] = (
            {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
            if sys.platform == "win32"
            else {"start_new_session": True}
        )
        with subprocess.Popen(
            [python, str(self._worker_script)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **options,
        ) as process:
            try:
                output, errors = process.communicate(json_module.dumps(job).encode(), limit)
            except subprocess.TimeoutExpired:
                raise FetchError(f"camoucat timed out after {limit:.0f} s") from None
            finally:
                _kill_process_tree(process)
        for line in reversed(output.decode("utf-8", errors="replace").splitlines()):
            if line.startswith(RESULT_PREFIX):
                with suppress(ValueError):
                    return json_module.loads(line.removeprefix(RESULT_PREFIX))
        detail = errors.decode("utf-8", errors="replace").strip()
        detail = redact(detail, job["proxy"])[-400:]
        raise FetchError(f"camoucat worker failed (exit {process.returncode}): {detail}")
