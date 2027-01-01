from __future__ import annotations

import base64
import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from StealthPlex.browsers import has_chrome, virtual_display, with_params
from StealthPlex.cookies import cookie_matches, cookies_from_browser, request_cookies
from StealthPlex.engines.base import is_importable
from StealthPlex.exceptions import EngineUnavailable, FetchError
from StealthPlex.identity import Cookie, Identity
from StealthPlex.network import redact
from StealthPlex.processes import run_worker
from StealthPlex.response import Response
from StealthPlex.types import EngineId, EngineKind

if TYPE_CHECKING:
    from scrapling.engines.toolbelt.custom import Response as ScraplingResponse

START_TIME = 30.0
_WORKER_SCRIPT = Path(__file__).with_name("worker.py")


def _normalize_headers(headers: Any) -> dict[str, str]:
    """Convert headers mapping to plain str dict."""
    if headers is None:
        return {}
    if hasattr(headers, "items"):
        return {str(k): str(v) for k, v in headers.items()}
    return {}


def response_from_scrapling(
    upstream: ScraplingResponse,
    *,
    engine: EngineId = "scrapling",
    attempts: tuple[str, ...] = (),
) -> Response:
    """Build StealthPlex Response from Scrapling Response."""
    content: bytes = upstream.body or b""
    final_url = str(upstream.url)
    received = cookies_from_browser(upstream.cookies)
    encoding: str = getattr(upstream, "encoding", None) or "utf-8"
    try:
        text = content.decode(encoding, errors="replace")
    except Exception:
        text = ""
    return Response(
        status_code=int(upstream.status),
        headers=_normalize_headers(upstream.headers),
        content=content,
        text=text,
        url=final_url,
        cookies={c.name: c.value for c in received if cookie_matches(c, final_url)},
        engine=engine,
        handle=upstream,
        attempts=attempts,
        identity=_identity(upstream),
        cookie_list=received,
    )


def _identity(upstream: ScraplingResponse) -> Identity | None:
    """Read the browser identity from the headers the browser really sent."""
    sent = {k.lower(): v for k, v in _normalize_headers(upstream.request_headers).items()}
    if "user-agent" not in sent:
        return None
    hints = {k: v for k, v in sent.items() if k.startswith("sec-ch-ua")}
    return Identity(sent["user-agent"], hints)


def _browser_cookie(cookie: Cookie) -> dict[str, Any]:
    """Convert a Cookie to the form Playwright based browsers take."""
    record: dict[str, Any] = {
        "name": cookie.name,
        "value": cookie.value,
        "domain": cookie.domain if cookie.host_only else f".{cookie.domain}",
        "path": cookie.path,
        "secure": cookie.secure,
    }
    if cookie.expires:
        record["expires"] = cookie.expires
    return record


def _decode_body(body_b64: str, encoding: str) -> tuple[bytes, str]:
    """Decode base64 response bytes and text using encoding with UTF-8 fallback."""
    content = base64.b64decode(body_b64) if body_b64 else b""
    try:
        text = content.decode(encoding, errors="replace")
    except LookupError:
        text = content.decode("utf-8", errors="replace")
    return content, text


def _identity_from_payload(raw: Any) -> Identity | None:
    """Rebuild Identity from the worker JSON payload."""
    if not isinstance(raw, dict):
        return None
    agent = raw.get("user_agent")
    if not isinstance(agent, str) or not agent:
        return None
    headers = _normalize_headers(raw.get("headers"))
    return Identity(agent, headers)


class ScraplingEngine:
    """scrapling engine adapter running StealthyFetcher in an isolated subprocess."""

    def __init__(
        self,
        *,
        worker_script: Path | None = None,
        python_executable: str | None = None,
        start_time: float = START_TIME,
    ) -> None:
        """Initialize adapter with optional custom worker or Python path."""
        self._worker_script = worker_script or _WORKER_SCRIPT
        self._custom_worker = worker_script is not None or python_executable is not None
        self._python_executable = python_executable
        self._start_time = start_time

    @property
    def id(self) -> EngineId:
        """Return engine identifier scrapling."""
        return "scrapling"

    @property
    def kind(self) -> EngineKind:
        """Return engine kind browser."""
        return "browser"

    def installed(self) -> bool:
        """Return True when scrapling and its browser driver are installed."""
        return is_importable("scrapling") and is_importable("patchright")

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
        """Fetch URL via StealthyFetcher in a worker process; GET/HEAD only."""
        if method.upper() not in ("GET", "HEAD"):
            raise NotImplementedError(
                f"scrapling is browser-based; {method.upper()} not supported"
            )
        if not self._custom_worker and not self.installed():
            raise EngineUnavailable(self.id, "run: uv sync --extra scrapling")
        target = with_params(url, params)
        seconds = timeout or 60.0
        solve = solve_captcha and solve_cloudflare
        job_cookies = [_browser_cookie(c) for c in (*cookie_list, *request_cookies(url, cookies))]
        python = self._python_executable or sys.executable
        with virtual_display() as visible:
            hidden = headless if headless is not None else not visible
            job: dict[str, Any] = {
                "url": target,
                "headless": hidden,
                "solve_cloudflare": solve,
                "real_chrome": has_chrome(),
                "timeout_ms": int(seconds * 1000),
                "cookies": job_cookies,
                "proxy": proxy,
            }
            env = dict(os.environ)
            result = run_worker(
                self.id,
                python,
                self._worker_script,
                job,
                seconds + self._start_time,
                env=env,
                proxy=proxy,
            )
        if not result.get("ok"):
            raw_error = str(result.get("error") or "")
            if "Executable doesn't exist" in raw_error:
                hint = "no browser found; install Google Chrome or run: "
                raise EngineUnavailable(
                    self.id, hint + "python -m StealthPlex install scrapling"
                )
            raise FetchError(f"scrapling: {redact(raw_error, proxy)}")
        content, text = _decode_body(
            str(result.get("body_b64") or ""),
            str(result.get("encoding") or "utf-8"),
        )
        final_url = str(result["url"])
        found = cookies_from_browser(result.get("cookies") or ())
        return Response(
            status_code=int(result["status"]),
            headers=_normalize_headers(result.get("headers")),
            content=content,
            text=text,
            url=final_url,
            cookies={c.name: c.value for c in found if cookie_matches(c, final_url)},
            engine=self.id,
            handle=None,
            attempts=(self.id,),
            identity=_identity_from_payload(result.get("identity")),
            cookie_list=found,
        )
