"""Picks the engine for every request by what the site does; the same for sync and async."""

from __future__ import annotations

import logging
import time
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Any

from StealthPlex.browsers import BROWSER_SLOTS
from StealthPlex.cookies import domain_matches, host_of, request_cookies
from StealthPlex.detect import detect_block
from StealthPlex.engines.base import Engine
from StealthPlex.engines.registry import create_engine, installed_engine_ids
from StealthPlex.exceptions import (
    BrowserUnavailable,
    EngineUnavailable,
    EscalationExhausted,
    FetchError,
)
from StealthPlex.fallback import resolve_fallback_chain
from StealthPlex.headers import natural_headers
from StealthPlex.identity import Cookie, Identity
from StealthPlex.network import classify_error, followed_redirect, redact
from StealthPlex.passbook import Passbook
from StealthPlex.progress import Messages
from StealthPlex.response import Response
from StealthPlex.session import Pass, Session, is_check_cookie
from StealthPlex.steps import Flow, Pause, Send, Take, Work
from StealthPlex.types import BROWSER_ENGINES, EngineId

log = logging.getLogger("StealthPlex")

_SAFE_TO_REPEAT = frozenset({"GET", "HEAD", "OPTIONS", "PUT", "DELETE"})
_RETRY_PAUSE = 0.3
_LEAST_BROWSER_SECONDS = 10.0
_VENDOR_NAMES = {
    "akamai": "Akamai",
    "anubis": "Anubis",
    "aws_waf": "AWS",
    "cloudflare": "Cloudflare",
    "datadome": "DataDome",
    "ddos_guard": "DDoS-Guard",
    "f5": "F5",
    "fastly": "Fastly",
    "google": "Google",
    "imperva": "Imperva",
    "kasada": "Kasada",
    "ozon": "Ozon",
    "perimeterx": "PerimeterX",
    "qrator": "Qrator",
    "sucuri": "Sucuri",
    "vercel": "Vercel",
    "wildberries": "Wildberries",
}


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
    vendor: str = ""


class Router:
    """Settings, engines and session of one client, and the way a request takes."""

    def __init__(
        self,
        *,
        fallback: list[EngineId] | None = None,
        proxy: str | None = None,
        headless: bool | None = None,
        browser_timeout: float = 90.0,
        remember: bool = True,
        progress: bool | None = None,
    ) -> None:
        """Init client; browser_timeout is what all browsers of one request share."""
        self._messages = Messages(progress)
        self._session = Session(Passbook() if remember else None)
        self._fallback_explicit = fallback
        self._proxy = proxy
        self._headless = headless
        self._browser_timeout = browser_timeout
        self._engines: dict[EngineId, Engine] = {}
        self._chains: dict[bool | None, tuple[EngineId, ...]] = {}

    def _flow(self, method: str, url: str, kwargs: dict[str, Any]) -> Flow[Response]:
        """Go through the engines until the page is there or nothing can help."""
        job = self._job(method, url, kwargs)
        headless = job.browser_options["headless"]
        chain = self._chain(headless)
        if not chain:
            raise EngineUnavailable("any", "no engine is installed")
        fast = [e for e in chain if not self._is_browser(e)]
        steps = deque(chain)
        if job.method == "GET" and self._session.is_browser_only(url, job.proxy):
            browsers = [e for e in chain if self._is_browser(e)]
            if browsers:
                steps, fast = deque(browsers), []

        trail = _Trail(browser_seconds=self._browser_timeout)
        last: Response | None = None
        ready = False
        while steps:
            if not (ready or trail.unreachable) and self._is_browser(steps[0]):
                ready = True
                yield from self._get_browser(job, trail)
                if self._fallback_explicit is None:
                    steps = deque(e for e in self._chain(headless) if self._is_browser(e))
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
                response = yield from self._browse(engine_id, job, fast, trail, seconds)
            else:
                response = yield from self._send(engine_id, job, trail)
            if response is None:
                continue
            last = response
            if response.block is None:
                return response
            trail.vendor = _VENDOR_NAMES.get(response.block.vendor, trail.vendor)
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

    def _get_browser(self, job: _Job, trail: _Trail) -> Flow[None]:
        """Have a browser on this machine; only the very first time this takes a while."""
        # Loaded late: most requests never need it.
        from StealthPlex.provision import ensure_browser

        headless = job.browser_options["headless"]
        try:
            yield Work(lambda: ensure_browser(self._messages, window=not headless))
        except BrowserUnavailable as exc:
            trail.errors["browser"] = str(exc)
        # A new browser may change the best order.
        self._chains.pop(headless, None)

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
        kwargs["headers"] = natural_headers(
            method.upper(), url, kwargs.get("headers"), json=kwargs.get("json")
        )
        options = {key: value for key, value in kwargs.items() if value is not None}
        return _Job(method.upper(), url, proxy, cookies, options, browser_options)

    def _chain(self, headless: bool | None) -> tuple[EngineId, ...]:
        """Return the installed engines in the order to try them; looked up only once."""
        if headless not in self._chains:
            self._chains[headless] = resolve_fallback_chain(
                use_default=self._fallback_explicit is None,
                explicit=self._fallback_explicit,
                installed=installed_engine_ids(),
                headless=headless,
            )
        return self._chains[headless]

    def _engine(self, engine_id: EngineId) -> Engine:
        """Return the engine, kept between requests so connections stay open."""
        engine = self._engines.get(engine_id)
        # Two threads may come here at once; both get the engine that was kept first.
        return engine or self._engines.setdefault(engine_id, create_engine(engine_id))

    def _forget_engines(self) -> tuple[Engine, ...]:
        """Take the engines out of use, so that their connections can be closed."""
        engines, self._engines = tuple(self._engines.values()), {}
        return engines

    @staticmethod
    def _is_browser(engine_id: EngineId) -> bool:
        """True if the engine starts a real browser."""
        return engine_id in BROWSER_ENGINES

    def _saved_cookies(self, job: _Job, identity: Identity | None) -> tuple[Cookie, ...]:
        """Return the saved cookies, without those the caller replaces for this request."""
        own, host = job.cookies or {}, host_of(job.url)
        return tuple(
            c
            for c in self._session.all_cookies(job.proxy, identity)
            if c.name not in own or not domain_matches(host, c.domain, host_only=c.host_only)
        )

    def _send(self, engine_id: EngineId, job: _Job, trail: _Trail) -> Flow[Response | None]:
        """Send the request over fast HTTP; None when no response came back."""
        trail.attempts.append(engine_id)
        for last_try in (False, True):
            earned = self._session.pass_for(job.url, job.proxy)
            identity = earned.identity if earned else None
            extra: dict[str, Any] = {"identity": identity} if identity else {}
            if job.proxy:
                extra["proxy"] = job.proxy
            try:
                options = {
                    "cookies": job.cookies,
                    "cookie_list": self._saved_cookies(job, identity),
                    **extra,
                    **job.options,
                }
                raw = yield Send(self._engine(engine_id), job.method, job.url, options)
            except Exception as exc:
                failure = classify_error(exc)
                if job.method not in _SAFE_TO_REPEAT and followed_redirect(exc):
                    failure = "other"
                trail.errors[engine_id] = redact(f"{type(exc).__name__}: {exc}", job.proxy)
                trail.unreachable = failure == "unreachable"
                again = failure in ("unreachable", "connect") or (
                    failure == "dropped" and job.method in _SAFE_TO_REPEAT
                )
                if again and not last_try:
                    yield Pause(_RETRY_PAUSE)
                    continue
                if failure in ("other", "dropped") and job.method not in _SAFE_TO_REPEAT:
                    raise FetchError(
                        f"{job.method} {job.url} failed in {engine_id} and may have reached the "
                        f"site, so it was not sent again: {trail.errors[engine_id]}"
                    ) from None
                return None
            trail.errors.pop(engine_id, None)
            trail.unreachable, trail.used_pass = False, earned
            response = self._finish(raw, trail)
            # The cookies of a refusal mark their owner as a bot, also in a browser.
            if response.block is None or response.block.vendor == "unknown":
                self._session.store(self._received(raw), job.proxy, identity)
            if earned and response.block and response.block.next_step == "browser":
                places = job.url, response.url
                yield Work(lambda: self._session.drop_pass(earned, *places))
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
    ) -> Flow[Response | None]:
        """Pass the check in a browser, then repeat the request over fast HTTP with that pass."""
        readable = job.method in ("GET", "HEAD")
        page: Response | None = None
        gate = self._session.gate(job.url, job.proxy)
        while True:
            # An engine may fail on the way, then the next one takes over.
            usable = next((e for e in fast if e not in trail.errors), None)
            if not usable and not readable:
                trail.errors[engine_id] = f"a browser cannot send {job.method}; add an HTTP engine"
                return None
            yield Take(gate)
            try:
                earned = self._session.pass_for(job.url, job.proxy)
                shared = usable and earned and earned != trail.used_pass
                if readable and self._session.is_browser_only(job.url, job.proxy):
                    shared = False
                if not shared:
                    page = yield from self._open_page(engine_id, job, trail, seconds)
                    break
            finally:
                gate.release()
            # Another request passed the check since this one went out.
            response = yield from self._send(usable, job, trail)
            if response and self._is_final(job, response):
                return response
        if page is None or page.blocked:
            return page
        response = None
        for usable in [e for e in fast if e not in trail.errors]:
            response = yield from self._send(usable, job, trail)
            if response is not None:
                break
        if response and not response.blocked:
            return response
        if response and not self._is_final(job, response):
            self._session.mark_browser_only(job.url, job.proxy)
        if not readable:
            return response
        return replace(page, attempts=tuple(trail.attempts))

    def _open_page(
        self, engine_id: EngineId, job: _Job, trail: _Trail, seconds: float
    ) -> Flow[Response | None]:
        """Open the URL in one browser and keep its pass; None when the browser failed."""
        host = host_of(job.url)
        check = f"{trail.vendor} check, opening a browser" if trail.vendor else "opening a browser"
        with self._messages.step(f"{host}: {check}") as step:
            page = yield from self._visit(engine_id, job, trail, seconds)
            if page is None or page.blocked:
                step.failed(f"{host}: the browser did not get the page")
            else:
                step.done(f"{host}: {'check passed' if trail.vendor else 'page opened'}")
        return page

    def _visit(
        self, engine_id: EngineId, job: _Job, trail: _Trail, seconds: float
    ) -> Flow[Response | None]:
        """Load the page in the browser and learn its cookies and identity."""
        trail.attempts.append(engine_id)
        host, earned = host_of(job.url), self._session.pass_for(job.url, job.proxy)
        # A pass helps only the browser that earned it.
        identity = earned.identity if earned and earned.engine == engine_id else None
        known = tuple(
            c
            for c in self._saved_cookies(job, identity)
            if domain_matches(host, c.domain, host_only=c.host_only)
            and (identity or not is_check_cookie(c.name))
        )
        options = {
            "cookies": job.cookies,
            "cookie_list": known,
            "identity": identity,
            "proxy": job.proxy,
            "timeout": seconds,
            **job.browser_options,
        }
        if engine_id == "scrapling" and trail.vendor not in ("", "Cloudflare"):
            # It waits 5 seconds for a Cloudflare check, also where there is none.
            options["solve_cloudflare"] = False
        engine = self._engine(engine_id)
        yield Take(BROWSER_SLOTS)
        started = time.monotonic()
        try:
            raw = yield Work(lambda: engine.request("GET", job.url, **options))
        except Exception as exc:
            trail.errors[engine_id] = redact(f"{type(exc).__name__}: {exc}", job.proxy)
            log.debug("%s failed: %s", engine_id, trail.errors[engine_id])
            return None
        finally:
            BROWSER_SLOTS.release()
            trail.browser_seconds -= time.monotonic() - started
        page, received = self._finish(raw, trail), self._received(raw)
        if page.identity and not page.blocked:
            learned = job.url, page.identity, job.proxy, page.url, received, engine_id
            yield Work(lambda: self._session.remember_pass(*learned))
        else:
            self._session.store(received, job.proxy, page.identity)
        return page
