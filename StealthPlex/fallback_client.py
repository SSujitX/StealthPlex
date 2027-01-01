from __future__ import annotations

import logging
import time
from collections import deque
from dataclasses import dataclass, field, replace
from typing import Any

from StealthPlex.browsers import BROWSER_LOCK
from StealthPlex.cookies import request_cookies
from StealthPlex.detect import detect_block
from StealthPlex.engines.base import Engine
from StealthPlex.engines.registry import create_engine, installed_engine_ids
from StealthPlex.exceptions import EngineUnavailable, EscalationExhausted, FetchError
from StealthPlex.fallback import resolve_fallback_chain
from StealthPlex.network import classify_error, redact
from StealthPlex.response import Response
from StealthPlex.session import Session
from StealthPlex.types import EngineId

log = logging.getLogger("StealthPlex")

_SAFE_TO_REPEAT = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
_RETRY_PAUSE = 0.3


@dataclass(frozen=True, slots=True)
class _Job:
    """One request as the caller asked for it."""

    method: str
    url: str
    proxy: str | None
    cookies: dict[str, str] | None
    options: dict[str, Any]
    browser_options: dict[str, Any]


@dataclass(slots=True)
class _Trail:
    """What happened so far while one request went through the engines."""

    attempts: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)
    unreachable: bool = False


class FallbackClient:
    """Smart multi-engine client — the default mode of StealthPlex.

    Fast HTTP first. When a site blocks, the kind of block decides what happens:
      - challenge or captcha: one browser passes it, then fast HTTP goes on with that pass
      - denied: the next engine tries
      - IP ban or rate limit: no engine can help, the response says so in ``block``

    Usage::

        from StealthPlex import Fetch

        fetch = Fetch()
        resp = fetch.get("https://protected-site.com")
        print(resp.text)       # HTML
        print(resp.json())     # JSON
        print(resp.engine)     # which engine got the page
        print(resp.block)      # None, or why the site still refuses
    """

    def __init__(
        self,
        *,
        fallback: list[EngineId] | None = None,
        proxy: str | None = None,
        headless: bool | None = None,
        browser_timeout: float = 60.0,
    ) -> None:
        """Init client; fallback=None uses the default order, headless=None decides itself."""
        self._session = Session()
        self._fallback_explicit = fallback
        self._proxy = proxy
        self._headless = headless
        self._browser_timeout = browser_timeout
        self._engines: dict[EngineId, Engine] = {}

    # ------------------------------------------------------------------
    # HTTP methods with full IDE autocomplete signatures
    # ------------------------------------------------------------------

    def get(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        allow_redirects: bool | None = None,
        redirect: bool | None = None,
        stream: bool | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        """HTTP GET with stealth fallback chain."""
        return self.request(
            "GET", url, headers=headers, cookies=cookies, params=params,
            timeout=timeout, allow_redirects=allow_redirects,
            redirect=redirect, stream=stream, proxy=proxy, **kwargs,
        )

    def post(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json: Any = None,
        timeout: float | None = None,
        allow_redirects: bool | None = None,
        redirect: bool | None = None,
        stream: bool | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        """HTTP POST with stealth fallback chain."""
        return self.request(
            "POST", url, headers=headers, cookies=cookies, params=params,
            data=data, json=json, timeout=timeout,
            allow_redirects=allow_redirects, redirect=redirect,
            stream=stream, proxy=proxy, **kwargs,
        )

    def put(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json: Any = None,
        timeout: float | None = None,
        allow_redirects: bool | None = None,
        redirect: bool | None = None,
        stream: bool | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        """HTTP PUT with stealth fallback chain."""
        return self.request(
            "PUT", url, headers=headers, cookies=cookies, params=params,
            data=data, json=json, timeout=timeout,
            allow_redirects=allow_redirects, redirect=redirect,
            stream=stream, proxy=proxy, **kwargs,
        )

    def delete(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        allow_redirects: bool | None = None,
        redirect: bool | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        """HTTP DELETE with stealth fallback chain."""
        return self.request(
            "DELETE", url, headers=headers, cookies=cookies, params=params,
            timeout=timeout, allow_redirects=allow_redirects,
            redirect=redirect, proxy=proxy, **kwargs,
        )

    def head(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        allow_redirects: bool | None = None,
        redirect: bool | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        """HTTP HEAD with stealth fallback chain."""
        return self.request(
            "HEAD", url, headers=headers, cookies=cookies, params=params,
            timeout=timeout, allow_redirects=allow_redirects,
            redirect=redirect, proxy=proxy, **kwargs,
        )

    def options(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        timeout: float | None = None,
        allow_redirects: bool | None = None,
        redirect: bool | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        """HTTP OPTIONS with stealth fallback chain."""
        return self.request(
            "OPTIONS", url, headers=headers, cookies=cookies, params=params,
            timeout=timeout, allow_redirects=allow_redirects,
            redirect=redirect, proxy=proxy, **kwargs,
        )

    def patch(
        self,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        cookies: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        data: Any = None,
        json: Any = None,
        timeout: float | None = None,
        allow_redirects: bool | None = None,
        redirect: bool | None = None,
        stream: bool | None = None,
        proxy: str | None = None,
        **kwargs: Any,
    ) -> Response:
        """HTTP PATCH with stealth fallback chain."""
        return self.request(
            "PATCH", url, headers=headers, cookies=cookies, params=params,
            data=data, json=json, timeout=timeout,
            allow_redirects=allow_redirects, redirect=redirect,
            stream=stream, proxy=proxy, **kwargs,
        )

    # ------------------------------------------------------------------
    # Core: pick the engine by what blocks the request
    # ------------------------------------------------------------------

    def request(self, method: str, url: str, **kwargs: Any) -> Response:
        """Send one request; see the class docs for how engines are picked."""
        job = self._job(method, url, kwargs)
        chain = self._chain()
        if not chain:
            raise EngineUnavailable("any", "no engines installed; run: uv sync --extra all")
        fast = [e for e in chain if not self._is_browser(e)]
        steps = deque(chain)
        if job.method == "GET" and self._session.is_browser_only(url, job.proxy):
            browsers = [e for e in chain if self._is_browser(e)]
            if browsers:
                steps, fast = deque(browsers), []

        trail = _Trail()
        last: Response | None = None
        while steps:
            engine_id = steps.popleft()
            browser = self._is_browser(engine_id)
            if browser and trail.unreachable:
                continue
            if browser:
                response = self._browse(engine_id, job, fast, trail)
            else:
                response = self._send(engine_id, job, trail)
            if response is None:
                continue
            last = response
            if response.block is None:
                return response
            log.debug("%s: %s", engine_id, response.block)
            step = response.block.next_step
            if step in ("new_ip", "wait") or (browser and step == "next_engine"):
                return response
            if step == "browser" and any(self._is_browser(e) for e in steps):
                steps = deque(e for e in steps if self._is_browser(e))

        if last is not None:
            return last
        raise EscalationExhausted(url, trail.attempts, trail.errors)

    def _job(self, method: str, url: str, kwargs: dict[str, Any]) -> _Job:
        """Sort the caller's arguments into one request."""
        redirect = kwargs.pop("redirect", None)
        if kwargs.get("allow_redirects") is None:
            kwargs["allow_redirects"] = redirect
        proxy = kwargs.pop("proxy", None) or self._proxy
        cookies = kwargs.pop("cookies", None)
        browser_options = {
            key: kwargs[key]
            for key in ("solve_captcha", "solve_cloudflare", "headless")
            if kwargs.get(key) is not None
        }
        browser_options.setdefault("headless", self._headless)
        browser_options["params"] = kwargs.get("params")
        options = {key: value for key, value in kwargs.items() if value is not None}
        return _Job(method.upper(), url, proxy, cookies, options, browser_options)

    def _chain(self) -> tuple[EngineId, ...]:
        """Return the installed engines in the order to try them."""
        return resolve_fallback_chain(
            use_default=self._fallback_explicit is None,
            explicit=self._fallback_explicit,
            installed=installed_engine_ids(),
        )

    def _engine(self, engine_id: EngineId) -> Engine:
        """Return the engine, kept between requests so connections stay open."""
        if engine_id not in self._engines:
            self._engines[engine_id] = create_engine(engine_id)
        return self._engines[engine_id]

    def _is_browser(self, engine_id: EngineId) -> bool:
        """True if the engine starts a real browser."""
        return getattr(self._engine(engine_id), "kind", "http") == "browser"

    def _send(self, engine_id: EngineId, job: _Job, trail: _Trail) -> Response | None:
        """Send the request over fast HTTP; None when no response came back."""
        trail.attempts.append(engine_id)
        for last_try in (False, True):
            earned = self._session.pass_for(job.url, job.proxy)
            extra: dict[str, Any] = {"identity": earned.identity} if earned else {}
            if job.proxy:
                extra["proxy"] = job.proxy
            try:
                raw = self._engine(engine_id).request(
                    job.method,
                    job.url,
                    cookies=job.cookies,
                    cookie_list=self._session.all_cookies(),
                    **extra,
                    **job.options,
                )
            except Exception as exc:
                failure = classify_error(exc)
                trail.errors[engine_id] = redact(f"{type(exc).__name__}: {exc}", job.proxy)
                trail.unreachable = failure == "unreachable"
                if failure != "other" and not last_try:
                    time.sleep(_RETRY_PAUSE)
                    continue
                if failure == "other" and job.method not in _SAFE_TO_REPEAT:
                    raise FetchError(
                        f"{job.method} {job.url} failed in {engine_id} and may have reached the "
                        f"site, so it was not sent again: {trail.errors[engine_id]}"
                    ) from None
                return None
            trail.errors.pop(engine_id, None)
            trail.unreachable = False
            response = self._finish(raw, trail)
            if earned and response.block and response.block.next_step == "browser":
                self._session.drop_pass(earned, job.url)
            return response
        return None

    def _finish(self, raw: Response, trail: _Trail) -> Response:
        """Save cookies and note whether the response is a block page."""
        self._session.store(raw.cookie_list or request_cookies(raw.url, raw.cookies))
        return replace(raw, block=detect_block(raw), attempts=tuple(trail.attempts))

    def _browse(
        self, engine_id: EngineId, job: _Job, fast: list[EngineId], trail: _Trail
    ) -> Response | None:
        """Pass the check in a browser, then repeat the request over fast HTTP with that pass."""
        asked = time.monotonic()
        usable = next((e for e in fast if e not in trail.errors), None)
        with BROWSER_LOCK:
            earned = self._session.pass_for(job.url, job.proxy)
            if usable and earned and earned.earned > asked:
                response = self._send(usable, job, trail)
                if response and not response.blocked:
                    return response
            page = self._open_page(engine_id, job, trail)
        if page is None or page.blocked:
            return page
        if page.identity:
            self._session.remember_pass(job.url, page.identity, job.proxy)
        if usable:
            response = self._send(usable, job, trail)
            if response and not response.blocked:
                return response
            self._session.mark_browser_only(job.url, job.proxy)
            if job.method not in ("GET", "HEAD"):
                return response
        elif job.method not in ("GET", "HEAD"):
            trail.errors[engine_id] = f"a browser cannot send {job.method}; add an HTTP engine"
            return None
        return replace(page, attempts=tuple(trail.attempts))

    def _open_page(self, engine_id: EngineId, job: _Job, trail: _Trail) -> Response | None:
        """Open the URL in one browser; None when the browser failed."""
        trail.attempts.append(engine_id)
        try:
            raw = self._engine(engine_id).request(
                "GET",
                job.url,
                cookies=job.cookies,
                cookie_list=self._session.cookies_for(job.url),
                proxy=job.proxy,
                timeout=self._browser_timeout,
                **job.browser_options,
            )
        except Exception as exc:
            trail.errors[engine_id] = redact(f"{type(exc).__name__}: {exc}", job.proxy)
            log.debug("%s failed: %s", engine_id, trail.errors[engine_id])
            return None
        return self._finish(raw, trail)
