from __future__ import annotations

import logging
import time
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from StealthPlex.browsers import BROWSER_LOCK
from StealthPlex.cookies import domain_matches, host_of, request_cookies
from StealthPlex.detect import detect_block
from StealthPlex.engines.base import Engine
from StealthPlex.engines.registry import create_engine, installed_engine_ids
from StealthPlex.exceptions import EngineUnavailable, EscalationExhausted, FetchError
from StealthPlex.fallback import resolve_fallback_chain
from StealthPlex.identity import Cookie, Identity
from StealthPlex.network import classify_error, followed_redirect, redact
from StealthPlex.response import Response
from StealthPlex.session import EXIT_COOKIES, Pass, Session
from StealthPlex.types import EngineId

log = logging.getLogger("StealthPlex")

_SAFE_TO_REPEAT = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
_RETRY_PAUSE = 0.3
_LEAST_BROWSER_SECONDS = 10.0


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
    browser_seconds: float = 0.0
    used_pass: Pass | None = None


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
        browser_timeout: float = 90.0,
    ) -> None:
        """Init client; browser_timeout is what all browsers of one request share."""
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
        chain = self._chain(job.browser_options["headless"])
        if not chain:
            raise EngineUnavailable("any", "no engines installed; run: uv sync --extra all")
        fast = [e for e in chain if not self._is_browser(e)]
        steps = deque(chain)
        if job.method == "GET" and self._session.is_browser_only(url, job.proxy):
            browsers = [e for e in chain if self._is_browser(e)]
            if browsers:
                steps, fast = deque(browsers), []

        trail = _Trail(browser_seconds=self._browser_timeout)
        last: Response | None = None
        while steps:
            engine_id = steps.popleft()
            browser = self._is_browser(engine_id)
            if browser and trail.unreachable:
                continue
            if browser:
                least = min(_LEAST_BROWSER_SECONDS, self._browser_timeout)
                if trail.browser_seconds <= least / 2:
                    trail.errors[engine_id] = "no time left from browser_timeout"
                    continue
                share = trail.browser_seconds / (1 + sum(self._is_browser(e) for e in steps))
                seconds = max(share, min(least, trail.browser_seconds))
                response = self._browse(engine_id, job, fast, trail, seconds)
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
            if step == "next_engine" and not self._may_resend(job, response):
                return response
            if step == "browser" and any(self._is_browser(e) for e in steps):
                steps = deque(e for e in steps if self._is_browser(e))

        if last is not None:
            return last
        raise EscalationExhausted(url, trail.attempts, trail.errors)

    @staticmethod
    def _may_resend(job: _Job, response: Response) -> bool:
        """False for a form the site itself may have refused after working on it."""
        named = response.block is not None and response.block.vendor != "unknown"
        return named or job.method in _SAFE_TO_REPEAT

    def _is_final(self, job: _Job, response: Response) -> bool:
        """True when a browser cannot improve this answer, or the form must not go out again."""
        if response.block is None or response.block.next_step in ("new_ip", "wait"):
            return True
        return response.block.next_step == "next_engine" and not self._may_resend(job, response)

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

    def _chain(self, headless: bool | None) -> tuple[EngineId, ...]:
        """Return the installed engines in the order to try them."""
        return resolve_fallback_chain(
            use_default=self._fallback_explicit is None,
            explicit=self._fallback_explicit,
            installed=installed_engine_ids(),
            headless=headless,
        )

    def _engine(self, engine_id: EngineId) -> Engine:
        """Return the engine, kept between requests so connections stay open."""
        if engine_id not in self._engines:
            self._engines[engine_id] = create_engine(engine_id)
        return self._engines[engine_id]

    def _is_browser(self, engine_id: EngineId) -> bool:
        """True if the engine starts a real browser."""
        return getattr(self._engine(engine_id), "kind", "http") == "browser"

    def _saved_cookies(self, job: _Job, identity: Identity | None) -> tuple[Cookie, ...]:
        """Return the saved cookies, without those the caller replaces for this request."""
        own, host = job.cookies or {}, host_of(job.url)
        return tuple(
            c
            for c in self._session.all_cookies(job.proxy, identity)
            if c.name not in own or not domain_matches(host, c.domain, host_only=c.host_only)
        )

    def _send(self, engine_id: EngineId, job: _Job, trail: _Trail) -> Response | None:
        """Send the request over fast HTTP; None when no response came back."""
        trail.attempts.append(engine_id)
        for last_try in (False, True):
            trail.used_pass = earned = self._session.pass_for(job.url, job.proxy)
            identity = earned.identity if earned else None
            extra: dict[str, Any] = {"identity": identity} if identity else {}
            if job.proxy:
                extra["proxy"] = job.proxy
            try:
                raw = self._engine(engine_id).request(
                    job.method,
                    job.url,
                    cookies=job.cookies,
                    cookie_list=self._saved_cookies(job, identity),
                    **extra,
                    **job.options,
                )
            except Exception as exc:
                failure = classify_error(exc)
                if job.method not in _SAFE_TO_REPEAT and followed_redirect(exc):
                    failure = "other"
                trail.errors[engine_id] = redact(f"{type(exc).__name__}: {exc}", job.proxy)
                trail.unreachable = failure == "unreachable"
                if failure in ("unreachable", "connect") and not last_try:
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
            self._session.store(self._received(raw), job.proxy, identity)
            response = self._finish(raw, trail)
            if earned and response.block and response.block.next_step == "browser":
                self._session.drop_pass(earned, job.url, response.url)
            return response
        return None

    @staticmethod
    def _received(raw: Response) -> Iterable[Cookie]:
        """Return the cookies a response brought, each with its scope."""
        return raw.cookie_list or request_cookies(raw.url, raw.cookies)

    @staticmethod
    def _finish(raw: Response, trail: _Trail) -> Response:
        """Note the way the request took and whether the response is a block page."""
        return replace(raw, block=detect_block(raw), attempts=tuple(trail.attempts))

    def _browse(
        self, engine_id: EngineId, job: _Job, fast: list[EngineId], trail: _Trail, seconds: float
    ) -> Response | None:
        """Pass the check in a browser, then repeat the request over fast HTTP with that pass."""
        readable = job.method in ("GET", "HEAD")
        usable = next((e for e in fast if e not in trail.errors), None)
        if not usable and not readable:
            trail.errors[engine_id] = f"a browser cannot send {job.method}; add an HTTP engine"
            return None
        page: Response | None = None
        with BROWSER_LOCK:
            earned = self._session.pass_for(job.url, job.proxy)
            shared = bool(usable and earned and earned != trail.used_pass)
            if not shared:
                page = self._open_page(engine_id, job, trail, seconds)
        if shared:
            # Another thread passed the check since this request went out.
            response = self._send(usable, job, trail)
            if response and self._is_final(job, response):
                return response
            with BROWSER_LOCK:
                page = self._open_page(engine_id, job, trail, seconds)
        if page is None or page.blocked:
            return page
        if usable:
            response = self._send(usable, job, trail)
            if response and not response.blocked:
                return response
            if response and not self._is_final(job, response):
                self._session.mark_browser_only(job.url, job.proxy)
            if not readable:
                return response
        return replace(page, attempts=tuple(trail.attempts))

    def _open_page(
        self, engine_id: EngineId, job: _Job, trail: _Trail, seconds: float
    ) -> Response | None:
        """Open the URL in one browser and keep its pass; None when the browser failed."""
        trail.attempts.append(engine_id)
        host, earned = host_of(job.url), self._session.pass_for(job.url, job.proxy)
        # A pass helps only the browser that earned it.
        identity = earned.identity if earned and earned.engine == engine_id else None
        known = tuple(
            c
            for c in self._saved_cookies(job, identity)
            if domain_matches(host, c.domain, host_only=c.host_only)
            and (identity or c.name.lower() not in EXIT_COOKIES)
        )
        started = time.monotonic()
        try:
            raw = self._engine(engine_id).request(
                "GET",
                job.url,
                cookies=job.cookies,
                cookie_list=known,
                identity=identity,
                proxy=job.proxy,
                timeout=seconds,
                **job.browser_options,
            )
        except Exception as exc:
            trail.errors[engine_id] = redact(f"{type(exc).__name__}: {exc}", job.proxy)
            log.debug("%s failed: %s", engine_id, trail.errors[engine_id])
            return None
        finally:
            trail.browser_seconds -= time.monotonic() - started
        page, received = self._finish(raw, trail), self._received(raw)
        if page.identity and not page.blocked:
            self._session.remember_pass(
                job.url, page.identity, job.proxy, page.url, received, engine_id
            )
        else:
            self._session.store(received, job.proxy, page.identity)
        return page
