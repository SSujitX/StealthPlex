from __future__ import annotations

import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

from StealthPlex.browsers import preferred_browser, virtual_display, with_params
from StealthPlex.cookies import browser_cookies, cookie_matches, cookies_from_browser
from StealthPlex.engines.base import is_importable
from StealthPlex.exceptions import FetchError
from StealthPlex.identity import Cookie, Identity
from StealthPlex.network import redact
from StealthPlex.processes import STOP_TIME, run_worker
from StealthPlex.response import Response
from StealthPlex.session import EXIT_COOKIES
from StealthPlex.types import EngineId, EngineKind

_WORKER_SCRIPT = Path(__file__).with_name("worker.py")
# Without this, each start of Brave downloads 30 to 90 MB for itself, also through a proxy.
_BRAVE_ARGS = ["--disable-component-update"]
_BAD_CRED_CHARS = frozenset(':@\"\\\r\n')


def _proxy_options(proxy: str) -> dict[str, Any]:
    """Translate a proxy URL into the options seleniumbase cdp_util supports."""
    try:
        parts = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
        port = parts.port
    except ValueError:
        raise FetchError("seleniumbase received an invalid proxy URL") from None
    scheme = parts.scheme.lower()
    if scheme == "socks5h":
        scheme = "socks5"
    if scheme not in ("http", "https", "socks5"):
        raise FetchError(f"seleniumbase does not support {scheme!r} proxies")
    host = parts.hostname
    if not host or port is None:
        raise FetchError("seleniumbase proxy must include a host and port")
    if ":" in host:
        raise FetchError("seleniumbase does not support IPv6 proxy hosts")
    has_auth = parts.username is not None or parts.password is not None
    if has_auth:
        if scheme == "socks5":
            raise FetchError("seleniumbase does not support authenticated socks5 proxies")
        user = unquote(parts.username or "")
        password = unquote(parts.password or "")
        if any(ch in _BAD_CRED_CHARS for ch in user + password):
            raise FetchError(
                "seleniumbase proxy credentials cannot contain ':', '@', quotes, "
                "backslashes, or newlines"
            )
        target = f"https://{host}:{port}" if scheme == "https" else f"{host}:{port}"
        return {"proxy": f"{user}:{password}@{target}"}
    if scheme == "http":
        return {"proxy": f"{host}:{port}"}
    if scheme == "https":
        return {"browser_args": [f"--proxy-server=https://{host}:{port}"]}
    if host != "localhost" and "." not in host:
        return {"browser_args": [f"--proxy-server=socks5://{host}:{port}"]}
    return {"proxy": f"socks5://{host}:{port}"}


class SeleniumBaseEngine:
    """seleniumbase engine adapter running Chrome or Brave in an isolated subprocess."""

    def __init__(
        self,
        *,
        worker_script: Path | None = None,
        python_executable: str | None = None,
        stop_time: float = STOP_TIME,
    ) -> None:
        """Initialize adapter with optional custom worker or Python path."""
        self._worker_script = worker_script or _WORKER_SCRIPT
        self._python_executable = python_executable or sys.executable
        self._stop_time = stop_time

    @property
    def id(self) -> EngineId:
        """Return engine identifier seleniumbase."""
        return "seleniumbase"

    @property
    def kind(self) -> EngineKind:
        """Return engine kind browser."""
        return "browser"

    def installed(self) -> bool:
        """Return True when seleniumbase package is installed."""
        return is_importable("seleniumbase")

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
        headless: bool | None = None,
        solve_captcha: bool = True,
        solve_cloudflare: bool = True,
        **kwargs: Any,
    ) -> Response:
        """Fetch URL in Chrome or Brave and pass the challenge; GET/HEAD only."""
        if method.upper() not in ("GET", "HEAD"):
            raise NotImplementedError(
                f"seleniumbase is browser-based; {method.upper()} not supported"
            )
        target = with_params(url, params)
        seconds = timeout or 60.0
        options = _proxy_options(proxy) if proxy is not None else {}
        with virtual_display() as screen:
            hidden = headless if headless is not None else not screen.visible
            brave = preferred_browser(headless=hidden)
            if brave:
                options |= {
                    "browser_executable_path": brave,
                    "browser_args": [*options.get("browser_args", ()), *_BRAVE_ARGS],
                    "no_tt": True,
                }
            if identity and identity.is_brave != bool(brave):
                # A pass counts only for the browser that earned it.
                cookie_list = tuple(c for c in cookie_list if c.name.lower() not in EXIT_COOKIES)
            job = {
                "url": target,
                "options": options,
                "cookies": browser_cookies(url, cookies, cookie_list),
                "timeout": seconds,
                "headless": hidden,
                "solve": solve_captcha and solve_cloudflare,
            }
            result = run_worker(
                self.id,
                self._python_executable,
                self._worker_script,
                job,
                seconds + self._stop_time,
                env=screen.env,
                proxy=proxy,
            )
        if not result.get("ok"):
            raise FetchError(f"seleniumbase: {redact(str(result.get('error')), proxy)}")
        html, final_url = str(result["html"]), str(result["url"])
        found = cookies_from_browser(result["cookies"])
        return Response(
            status_code=int(result["status"]) or 200,
            headers={},
            content=html.encode("utf-8", errors="replace"),
            text=html,
            url=final_url,
            cookies={c.name: c.value for c in found if cookie_matches(c, final_url)},
            engine=self.id,
            handle=None,
            attempts=(self.id,),
            identity=Identity(str(result["user_agent"]), dict(result["client_hints"])),
            cookie_list=found,
        )
