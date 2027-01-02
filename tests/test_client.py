"""Checks the smart client with fake engines. Run: uv run tests/test_client.py."""

from __future__ import annotations

import asyncio
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from contextlib import nullcontext
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from itertools import chain
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest import mock

from StealthPlex import AsyncFetch, Fetch, chrome, fallback, provision, router
from StealthPlex.browsers import BROWSER_SLOTS
from StealthPlex.cookies import cookie_matches, parse_set_cookie
from StealthPlex.engines import registry
from StealthPlex.engines.base import CONNECT_TIMEOUT, HTTP_TIMEOUT, is_importable
from StealthPlex.engines.registry import create_engine
from StealthPlex.engines.seleniumbase import engine as seleniumbase_engine
from StealthPlex.exceptions import BrowserUnavailable, EscalationExhausted, FetchError
from StealthPlex.fallback_client import FallbackClient
from StealthPlex.headers import natural_headers
from StealthPlex.identity import Cookie, Identity
from StealthPlex.network import redact
from StealthPlex.passbook import Passbook
from StealthPlex.processes import STOP
from StealthPlex.response import Response
from StealthPlex.session import Pass, Session

CHALLENGE = "<title>Just a moment...</title><script>window._cf_chl_opt={cType:'managed'}</script>"
CHROME = Identity("Mozilla/5.0 Chrome/159.0.0.0", {"sec-ch-ua": '"Chromium";v="159"'})
FIREFOX = Identity("Mozilla/5.0 (X11; Linux x86_64; rv:162.0) Gecko/20100101 Firefox/162.0")
CLEARANCE = Cookie("cf_clearance", "PASS", "example.com", secure=True)
SITE = "https://shop.example.com/page"


def make_response(engine: str, status: int, text: str, url: str, **extra: Any) -> Response:
    """Return a small Response as an engine would."""
    headers = extra.pop("headers", {"content-type": "text/html"})
    return Response(
        status_code=status, headers=headers, content=text.encode(), text=text, url=url,
        cookies={}, engine=engine, handle=None, **extra,
    )


class FakeHttp:
    """HTTP engine that answers with a function of the request."""

    kind = "http"

    def __init__(self, name: str, answer: Callable[..., Response]) -> None:
        self.id, self.answer, self.calls = name, answer, []

    def installed(self) -> bool:
        """Always installed."""
        return True

    def request(self, method: str, url: str, **options: Any) -> Response:
        """Record the call and answer it."""
        self.calls.append((method, url, options))
        return self.answer(method, url, options)


class FakeBrowser(FakeHttp):
    """Browser engine that passes the check and gets a clearance cookie."""

    kind = "browser"


def passes(method: str, url: str, options: dict[str, Any]) -> Response:
    """Answer of a browser that got through."""
    earned = Cookie("cf_clearance", "PASS", "example.com", secure=True)
    return make_response(
        "seleniumbase", 200, "<html>browser page</html>", url,
        identity=CHROME, cookie_list=(earned,),
    )


def needs_pass(method: str, url: str, options: dict[str, Any]) -> Response:
    """Answer of a site that lets HTTP in only with cookie and matching identity."""
    names = {cookie.name for cookie in options["cookie_list"]}
    if "cf_clearance" in names and options.get("identity") == CHROME:
        return make_response("curl_cffi", 200, f"real {method}", url)
    headers = {"content-type": "text/html", "cf-mitigated": "challenge"}
    return make_response("curl_cffi", 403, CHALLENGE, url, headers=headers)


class AsyncInThreads:
    """Lets every check written for Fetch also run with AsyncFetch."""

    def __init__(self, **settings: Any) -> None:
        self.client = AsyncFetch(**settings)
        self._session = self.client._session

    def request(self, method: str, url: str, **options: Any) -> Response:
        """Send one request in an event loop of its own."""
        async def send() -> Response:
            try:
                return await self.client.request(method, url, **options)
            finally:
                for engine in self.client._engines.values():
                    if hasattr(engine, "aclose"):
                        await engine.aclose()

        return asyncio.run(send())

    def __getattr__(self, verb: str) -> Callable[..., Response]:
        return lambda url, **options: self.request(verb.upper(), url, **options)


class Engines:
    """Swap the registry for fake engines while a test runs."""

    def __init__(self, **engines: FakeHttp) -> None:
        self.engines = engines

    def __enter__(self) -> Engines:
        self.saved = dict(registry._REGISTRY)
        registry._REGISTRY.clear()
        for name, engine in self.engines.items():
            registry._REGISTRY[name] = lambda engine=engine: engine
        return self

    def __exit__(self, *_: object) -> None:
        registry._REGISTRY.clear()
        registry._REGISTRY.update(self.saved)


def test_pass_is_reused() -> None:
    """One browser run is enough: later requests stay on fast HTTP."""
    fast, other = FakeHttp("curl_cffi", needs_pass), FakeHttp("wreq", needs_pass)
    browser = FakeBrowser("seleniumbase", passes)
    with Engines(curl_cffi=fast, wreq=other, seleniumbase=browser):
        fetch = Fetch()
        first = fetch.get(SITE)
        assert first.text == "real GET" and first.engine == "curl_cffi", first
        assert first.attempts == ("curl_cffi", "seleniumbase", "curl_cffi"), first.attempts
        assert fetch.get("https://www.example.com/next").text == "real GET"
        assert len(browser.calls) == 1 and not other.calls


def test_post_gets_through_with_a_pass() -> None:
    """A blocked POST is sent again over HTTP once a browser has earned the pass."""
    fast, browser = FakeHttp("curl_cffi", needs_pass), FakeBrowser("seleniumbase", passes)
    with Engines(curl_cffi=fast, seleniumbase=browser):
        response = Fetch().post(SITE, json={"a": 1})
    assert response.text == "real POST"
    assert browser.calls[0][0] == "GET", "the browser must never send the form itself"
    assert fast.calls[-1][2]["json"] == {"a": 1}


def test_expired_pass_is_renewed() -> None:
    """When the site refuses an old pass, it is dropped and earned again."""
    state = {"valid": True}

    def site(method: str, url: str, options: dict[str, Any]) -> Response:
        if not state["valid"]:
            return needs_pass(method, url, {"cookie_list": ()})
        return needs_pass(method, url, options)

    def renew(method: str, url: str, options: dict[str, Any]) -> Response:
        assert not [c for c in options["cookie_list"] if c.name == "cf_clearance"]
        state["valid"] = True
        return passes(method, url, options)

    browser = FakeBrowser("seleniumbase", renew)
    with Engines(curl_cffi=FakeHttp("curl_cffi", site), seleniumbase=browser):
        fetch = Fetch()
        fetch.get(SITE)
        state["valid"] = False
        assert fetch.get(SITE).text == "real GET"
        assert len(browser.calls) == 2


def test_browser_only_site() -> None:
    """A site that never accepts HTTP gives the browser page and skips HTTP next time."""
    def refuse(method: str, url: str, options: dict[str, Any]) -> Response:
        return needs_pass(method, url, {"cookie_list": ()})

    fast, browser = FakeHttp("curl_cffi", refuse), FakeBrowser("seleniumbase", passes)
    with Engines(curl_cffi=fast, seleniumbase=browser):
        fetch = Fetch()
        first = fetch.get(SITE)
        assert first.engine == "seleniumbase" and not first.blocked
        before = len(fast.calls)
        second = fetch.get(SITE)
        assert second.attempts == ("seleniumbase",) and len(fast.calls) == before


def test_ban_and_rate_limit_start_no_browser() -> None:
    """A browser cannot fix an IP ban or a rate limit, so none is started."""
    ban = "<title>Access denied | x used Cloudflare to restrict access</title>Error code: 1006"
    cases = {
        "ip_ban": (403, f"<html>{ban}<span>Cloudflare Ray ID: 1</span></html>", {}),
        "rate_limit": (429, "<html>slow down</html>", {"retry-after": "30"}),
    }
    for kind, (status, text, extra) in cases.items():
        headers = {"content-type": "text/html", "server": "cloudflare", **extra}

        def site(
            method: str, url: str, options: dict[str, Any],
            status: int = status, text: str = text, headers: dict[str, str] = headers,
        ) -> Response:
            return make_response("curl_cffi", status, text, url, headers=headers)

        browser, other = FakeBrowser("seleniumbase", passes), FakeHttp("wreq", site)
        with Engines(curl_cffi=FakeHttp("curl_cffi", site), wreq=other, seleniumbase=browser):
            response = Fetch().get(SITE)
        assert response.blocked and response.block.kind == kind, (kind, response)
        assert not browser.calls and not other.calls, kind


def test_one_browser_for_many_threads() -> None:
    """Parallel requests to a blocked site share one browser run."""
    def slow(method: str, url: str, options: dict[str, Any]) -> Response:
        time.sleep(0.3)
        return passes(method, url, options)

    browser = FakeBrowser("seleniumbase", slow)
    with Engines(curl_cffi=FakeHttp("curl_cffi", needs_pass), seleniumbase=browser):
        fetch, results = Fetch(), []
        threads = [
            threading.Thread(target=lambda: results.append(fetch.get(SITE))) for _ in range(8)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert [r.text for r in results] == ["real GET"] * 8, results
    assert len(browser.calls) == 1, len(browser.calls)


def test_network_errors() -> None:
    """A glitch is retried, a dead host starts no browser, a POST is never sent twice."""
    class Glitch(Exception):
        """curl error with a code."""

        def __init__(self, code: int) -> None:
            self.code = code
            super().__init__(f"curl: ({code})")

    seen = {"count": 0}

    def once(method: str, url: str, options: dict[str, Any]) -> Response:
        seen["count"] += 1
        if seen["count"] == 1:
            raise Glitch(35)
        return make_response("curl_cffi", 200, "ok", url)

    browser = FakeBrowser("seleniumbase", passes)
    with Engines(curl_cffi=FakeHttp("curl_cffi", once), seleniumbase=browser):
        assert Fetch().get(SITE).attempts == ("curl_cffi",)

    def dead(method: str, url: str, options: dict[str, Any]) -> Response:
        raise Glitch(6)

    with Engines(curl_cffi=FakeHttp("curl_cffi", dead), seleniumbase=browser):
        try:
            Fetch().get(SITE)
        except EscalationExhausted as exc:
            assert "curl: (6)" in str(exc)
        else:
            raise AssertionError("a dead host must raise")

    def times_out(method: str, url: str, options: dict[str, Any]) -> Response:
        raise Glitch(28)

    fast, other = FakeHttp("curl_cffi", times_out), FakeHttp("wreq", times_out)
    with Engines(curl_cffi=fast, wreq=other, seleniumbase=browser):
        try:
            Fetch().post(SITE, data="order")
        except FetchError:
            assert len(fast.calls) == 1 and not other.calls
        else:
            raise AssertionError("a POST that timed out must not be sent again")
    assert not browser.calls


def test_form_is_sent_once() -> None:
    """A form the site itself refused is not sent again; one a firewall stopped is."""
    def refuse(method: str, url: str, options: dict[str, Any]) -> Response:
        return make_response("curl_cffi", 403, "<html>wrong token</html>", url)

    def firewall(method: str, url: str, options: dict[str, Any]) -> Response:
        headers = {"content-type": "text/html", "server": "cloudflare"}
        return make_response("curl_cffi", 403, "<p>Error code: 1020</p>", url, headers=headers)

    def fine(method: str, url: str, options: dict[str, Any]) -> Response:
        return make_response("wreq", 200, "ok", url)

    for method, answer, sent in (
        ("POST", refuse, 1), ("PATCH", refuse, 1), ("PUT", refuse, 2), ("POST", firewall, 2),
    ):
        fast, other = FakeHttp("curl_cffi", answer), FakeHttp("wreq", fine)
        browser = FakeBrowser("seleniumbase", passes)
        with Engines(curl_cffi=fast, wreq=other, seleniumbase=browser):
            response = Fetch().request(method, SITE)
        assert len(fast.calls) + len(other.calls) == sent, (method, answer.__name__)
        assert response.blocked == (sent == 1) and not browser.calls, (method, response)


def test_form_needs_an_http_engine() -> None:
    """Without an HTTP engine no browser is started for a form, as it cannot send one."""
    browser = FakeBrowser("seleniumbase", passes)
    with Engines(seleniumbase=browser):
        try:
            Fetch().post(SITE, data="x")
        except EscalationExhausted as exc:
            assert "cannot send POST" in str(exc)
        else:
            raise AssertionError("a browser cannot send a form")
    assert not browser.calls


def test_option_one_engine_does_not_know() -> None:
    """An option only one engine knows moves the request, also a form, to that engine."""
    def strict(method: str, url: str, options: dict[str, Any]) -> Response:
        raise TypeError("unexpected keyword argument 'verify'")

    def fine(method: str, url: str, options: dict[str, Any]) -> Response:
        return make_response("wreq", 200, "ok", url)

    with Engines(curl_cffi=FakeHttp("curl_cffi", strict), wreq=FakeHttp("wreq", fine)):
        assert Fetch().post(SITE, verify=False).text == "ok"


def test_pass_belongs_to_its_proxy() -> None:
    """A pass earned through one proxy is never used through another one."""
    one, two = "http://one.test:1", "http://two.test:2"

    def earn(method: str, url: str, options: dict[str, Any]) -> Response:
        assert not [c for c in options["cookie_list"] if c.name == "cf_clearance"]
        page = passes(method, url, options)
        cookie = Cookie("cf_clearance", options["proxy"], "example.com", secure=True)
        return make_response(
            "seleniumbase", 200, page.text, url, identity=CHROME, cookie_list=(cookie,),
        )

    def site(method: str, url: str, options: dict[str, Any]) -> Response:
        for cookie in options["cookie_list"]:
            assert cookie.name != "cf_clearance" or cookie.value == options["proxy"], cookie
        return needs_pass(method, url, options)

    browser = FakeBrowser("seleniumbase", earn)
    with Engines(curl_cffi=FakeHttp("curl_cffi", site), seleniumbase=browser):
        fetch = Fetch()
        fetch._session.store([Cookie("sid", "1", "example.com")])
        for proxy in (one, two, one, two):
            assert fetch.get(SITE, proxy=proxy).text == "real GET"
        names = {c.name for c in fetch._session.all_cookies(one, CHROME)}
        assert names == {"sid", "cf_clearance"}, names
        assert {c.name for c in fetch._session.all_cookies(one)} == {"sid"}
    assert len(browser.calls) == 2, len(browser.calls)


def test_browsers_share_their_time() -> None:
    """A page nobody gets past costs the browser time once, not once per browser."""
    now = [1000.0]
    given: list[float] = []

    def stuck(method: str, url: str, options: dict[str, Any]) -> Response:
        given.append(options["timeout"])
        now[0] += options["timeout"]
        return make_response("seleniumbase", 403, CHALLENGE, url)

    names = ("seleniumbase", "scrapling", "camoucat")
    browsers = {name: FakeBrowser(name, stuck) for name in names}
    with (
        Engines(curl_cffi=FakeHttp("curl_cffi", needs_pass), **browsers),
        mock.patch.object(router, "time", SimpleNamespace(monotonic=lambda: now[0])),
    ):
        order = ["curl_cffi", *names]
        assert Fetch(fallback=order, browser_timeout=90.0).get(SITE).blocked
        assert [round(seconds) for seconds in given] == [30, 30, 30], given
        given.clear()
        assert Fetch(fallback=order, browser_timeout=5.0).get(SITE).blocked
        assert given == [5.0], given


def test_no_browser_after_the_time_is_up() -> None:
    """A browser that took longer than its share leaves less for the others, or nothing."""
    now = [1000.0]

    def slow(method: str, url: str, options: dict[str, Any]) -> Response:
        now[0] += 85.0
        raise RuntimeError("stuck")

    first, second = FakeBrowser("seleniumbase", slow), FakeBrowser("scrapling", passes)
    with (
        Engines(curl_cffi=FakeHttp("curl_cffi", needs_pass), seleniumbase=first, scrapling=second),
        mock.patch.object(router, "time", SimpleNamespace(monotonic=lambda: now[0])),
    ):
        order = ["curl_cffi", "seleniumbase", "scrapling"]
        assert Fetch(fallback=order, browser_timeout=90.0).get(SITE).blocked
    assert len(first.calls) == 1 and not second.calls


def test_short_time_still_tries_every_browser() -> None:
    """A browser that fails at once leaves its time to the next one."""
    def missing(method: str, url: str, options: dict[str, Any]) -> Response:
        raise RuntimeError("chrome is missing")

    for seconds in (5.0, 10.0):
        second = FakeBrowser("scrapling", passes)
        with Engines(seleniumbase=FakeBrowser("seleniumbase", missing), scrapling=second):
            fetch = Fetch(fallback=["seleniumbase", "scrapling"], browser_timeout=seconds)
            assert fetch.get(SITE).text == "<html>browser page</html>"
        assert second.calls[0][2]["timeout"] <= seconds


def test_pass_found_while_waiting() -> None:
    """A thread that waited uses the pass of another one, without blocking other browsers."""
    held: list[bool] = []

    def site(method: str, url: str, options: dict[str, Any]) -> Response:
        if options.get("identity"):
            held.append(fetch._session.gate(SITE, None).locked())
        return needs_pass(method, url, options)

    fast, browser = FakeHttp("curl_cffi", site), FakeBrowser("seleniumbase", passes)
    with Engines(curl_cffi=fast, seleniumbase=browser):
        fetch, results = Fetch(), []
        thread = threading.Thread(target=lambda: results.append(fetch.get(SITE)))
        with fetch._session.gate(SITE, None):
            thread.start()
            while not fast.calls:
                time.sleep(0.01)
            time.sleep(0.1)
            fetch._session.remember_pass(SITE, CHROME, None, cookies=[CLEARANCE])
        thread.join()
    assert results[0].text == "real GET" and not browser.calls and held == [False], held


def test_pass_found_by_a_late_answer() -> None:
    """A pass earned while the first answer was still on its way is used, not earned again."""
    browser = FakeBrowser("seleniumbase", passes)

    def site(method: str, url: str, options: dict[str, Any]) -> Response:
        answer = needs_pass(method, url, options)
        if answer.status_code == 403:
            fetch._session.remember_pass(SITE, CHROME, None, cookies=[CLEARANCE])
        return answer

    with Engines(curl_cffi=FakeHttp("curl_cffi", site), seleniumbase=browser):
        fetch = Fetch()
        assert fetch.get(SITE).text == "real GET" and not browser.calls


def test_refused_shared_pass_opens_one_browser() -> None:
    """When the shared pass is refused, one of the waiting requests renews it for all."""
    browser, lock, good = FakeBrowser("seleniumbase", passes), threading.Lock(), ["PASS"]

    def renew(method: str, url: str, options: dict[str, Any]) -> Response:
        with lock:
            good[0] = f"PASS{len(browser.calls)}"
        time.sleep(0.05)
        earned = Cookie("cf_clearance", good[0], "example.com", secure=True)
        return replace(passes(method, url, options), cookie_list=(earned,))

    def site(method: str, url: str, options: dict[str, Any]) -> Response:
        # The site takes back the first pass right after its first use.
        values = {c.value for c in options["cookie_list"] if c.name == "cf_clearance"}
        if good[0] not in values or (good[0] == "PASS1" and used):
            return needs_pass(method, url, {"cookie_list": ()})
        used.append(good[0])
        return make_response("curl_cffi", 200, "real", url)

    browser.answer, used = renew, []
    with Engines(curl_cffi=FakeHttp("curl_cffi", site), seleniumbase=browser):
        fetch, texts = Fetch(), []
        threads = [
            threading.Thread(target=lambda: texts.append(fetch.get(SITE).text)) for _ in range(6)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert texts == ["real"] * 6 and len(browser.calls) == 2, (texts, len(browser.calls))


def test_shared_pass_is_tried_by_the_next_engine() -> None:
    """A pass nobody has answered to is not a refused one, so no second browser opens."""
    class Glitch(Exception):
        """curl error with a code."""

        code = 35

    def broken(method: str, url: str, options: dict[str, Any]) -> Response:
        if options.get("identity"):
            raise Glitch("curl: (35)")
        fetch._session.remember_pass(SITE, CHROME, None, cookies=[CLEARANCE])
        return needs_pass(method, url, options)

    browser = FakeBrowser("seleniumbase", passes)
    fast, other = FakeHttp("curl_cffi", broken), FakeHttp("wreq", needs_pass)
    with Engines(curl_cffi=fast, wreq=other, seleniumbase=browser):
        fetch = Fetch()
        answer = fetch.get(SITE)
    assert answer.text == "real GET" and not browser.calls, (answer, browser.calls)


def test_browser_solves_every_kind_of_check() -> None:
    """The browser presses buttons and moves sliders of all companies, not only Cloudflare's."""
    datadome = "<script>var dd={'rt':'c','host':'geo.captcha-delivery.com'}</script>"
    button = "<title>Access to this page has been denied</title><div id='px-captcha'></div>"
    jobs: list[dict[str, Any]] = []

    def worker(*args: Any, **_: Any) -> dict[str, Any]:
        jobs.append(args[3])
        return {
            "ok": True, "html": "<html>real</html>", "url": SITE, "cookies": [], "status": 200,
            "user_agent": CHROME.user_agent, "client_hints": {},
        }

    window = SimpleNamespace(args=(), brave=None, hidden=False, env={})
    for body, waits in ((CHALLENGE, True), (datadome, False), (button, False)):
        def site(method: str, url: str, _: Any, body: str = body) -> Response:
            return make_response("curl_cffi", 403, body, url)

        fast = FakeHttp("curl_cffi", site)
        with (
            mock.patch.object(seleniumbase_engine, "open_window", lambda *_: nullcontext(window)),
            mock.patch.object(seleniumbase_engine, "run_worker", worker),
            Engines(curl_cffi=fast, seleniumbase=seleniumbase_engine.SeleniumBaseEngine()),
        ):
            assert Fetch(remember=False).get(SITE).text == "<html>real</html>"
        assert jobs[-1]["solve"] is True, body
        scrapling = FakeBrowser("scrapling", passes)
        with Engines(curl_cffi=fast, scrapling=scrapling):
            Fetch(remember=False, fallback=["curl_cffi", "scrapling"]).get(SITE)
        assert scrapling.calls[0][2].get("solve_cloudflare", True) is waits, body
        with Engines(curl_cffi=fast, seleniumbase=(browser := FakeBrowser("seleniumbase", passes))):
            Fetch(remember=False).get(SITE, solve_cloudflare=False)
        assert browser.calls[0][2]["solve_cloudflare"] is False, "the caller decides"


def test_form_goes_out_once_with_a_shared_pass() -> None:
    """A form the site itself refused with another thread's pass is not sent again."""
    reached: list[str] = []
    browser = FakeBrowser("seleniumbase", passes)

    def site(method: str, url: str, options: dict[str, Any]) -> Response:
        if options.get("identity"):
            reached.append(method)
            return make_response("curl_cffi", status, "<h1>Refused by the shop</h1>", url)
        fetch._session.remember_pass(SITE, CHROME, None, cookies=[CLEARANCE])
        return needs_pass(method, url, options)

    with Engines(curl_cffi=FakeHttp("curl_cffi", site), seleniumbase=browser):
        for status in (403, 429):
            fetch = Fetch()
            answer = fetch.post(SITE, json={"amount": 100})
            assert answer.status_code == status and not browser.calls, answer
    assert reached == ["POST", "POST"], reached


def test_refused_form_keeps_fast_http() -> None:
    """A form the site refuses after a passed check says nothing about later requests."""
    def site(method: str, url: str, options: dict[str, Any]) -> Response:
        if method == "POST" and options.get("identity"):
            return make_response("curl_cffi", 403, "<h1>Invalid token</h1>", url)
        return needs_pass(method, url, options)

    browser = FakeBrowser("seleniumbase", passes)
    with Engines(curl_cffi=FakeHttp("curl_cffi", site), seleniumbase=browser):
        fetch = Fetch()
        assert fetch.post(SITE, json={"a": 1}).status_code == 403
        assert fetch.get(SITE).text == "real GET" and len(browser.calls) == 1


def test_passes_of_two_subdomains_live_together() -> None:
    """A pass for one host and a pass for the whole site do not push each other out."""
    one, two = "https://one.example.com/", "https://two.example.com/"
    own = Cookie("datadome", "OWN", "two.example.com", host_only=True)

    def site(method: str, url: str, options: dict[str, Any]) -> Response:
        need = (FIREFOX, "datadome") if url == two else (CHROME, "cf_clearance")
        names = {c.name for c in options["cookie_list"] if cookie_matches(c, url)}
        if options.get("identity") == need[0] and need[1] in names:
            return make_response("curl_cffi", 200, "real", url)
        return needs_pass(method, url, {"cookie_list": ()})

    def earn(method: str, url: str, options: dict[str, Any]) -> Response:
        who, cookie = (FIREFOX, own) if url == two else (CHROME, CLEARANCE)
        return make_response("seleniumbase", 200, "", url, identity=who, cookie_list=(cookie,))

    browser = FakeBrowser("seleniumbase", earn)
    with Engines(curl_cffi=FakeHttp("curl_cffi", site), seleniumbase=browser):
        fetch = Fetch()
        for url in (two, one, two, one, two, one):
            assert fetch.get(url).text == "real", url
    assert len(browser.calls) == 2, len(browser.calls)


def test_pass_after_a_redirect() -> None:
    """A pass earned behind a redirect to https counts there, and is dropped completely."""
    plain, landed = "http://shop.example.com/", "https://shop.example.com/"
    session = Session()
    session.remember_pass(plain, CHROME, None, landed, [CLEARANCE])
    earned = session.pass_for("https://www.example.com/", None)
    assert earned and session.pass_for(plain, None) == earned
    session.drop_pass(earned, plain)
    assert not session.pass_for(landed, None) and not session.all_cookies(None, CHROME)
    session.remember_pass("https://a.test/", CHROME, None, "https://b.test/")
    assert session.pass_for("https://a.test/", None) and session.pass_for("https://b.test/", None)
    session = Session()
    session.remember_pass(landed, CHROME, None, "https://login.other.test/", [CLEARANCE])
    assert session.pass_for("https://www.example.com/", None), "counts for the whole first site"
    # A browser that never got the clearance does not take over the pass of another one.
    session = Session()
    session.remember_pass("https://example.com/", CHROME, None, None, [CLEARANCE], "seleniumbase")
    session.remember_pass(landed, CHROME, None, "https://login.other.test/", [], "scrapling")
    kept = session.pass_for("https://www.example.com/", None)
    assert kept and kept.engine == "seleniumbase", kept


def test_dropping_a_pass_keeps_others() -> None:
    """A refused pass takes its own cookies along, never those of a newer or other pass."""
    def clearance(value: str, domain: str, host_only: bool = False) -> Cookie:
        return Cookie("cf_clearance", value, domain, secure=True, host_only=host_only)

    def names(url: str) -> list[str]:
        sent = session.all_cookies(None, CHROME)
        return sorted(c.value for c in sent if cookie_matches(c, url))

    one, two = "https://a.test/", "https://b.test/"
    session = Session()
    session.remember_pass(one, CHROME, None, two, [clearance("OLD", "b.test")])
    stale = session.pass_for(one, None)
    time.sleep(0.02)
    session.remember_pass(two, CHROME, None, cookies=[clearance("NEW", "b.test")])
    session.drop_pass(stale, one, two)
    assert session.pass_for(two, None) and names(two) == ["NEW"], "a newer pass stays whole"
    assert not session.pass_for(one, None)

    root, shop, other = (f"https://{name}example.com/" for name in ("", "shop.", "other."))
    session = Session()
    session.remember_pass(root, CHROME, None, cookies=[clearance("ROOT", "example.com", True)])
    session.remember_pass(
        shop, CHROME, None, cookies=[clearance("SHOP", "shop.example.com", True)]
    )
    session.drop_pass(session.pass_for(shop, None), shop)
    assert session.pass_for(root, None) and names(root) == ["ROOT"] and names(shop) == []

    session = Session()
    session.remember_pass(other, CHROME, None, cookies=[clearance("WIDE", "example.com")])
    session.remember_pass(
        shop, FIREFOX, None, cookies=[clearance("SHOP", "shop.example.com", True)]
    )
    assert session.pass_for(other, None).identity == CHROME and names(other) == ["WIDE"]
    assert session.pass_for(shop, None).identity == FIREFOX

    both = [Cookie("datadome", "D", "shop.example.com", "/", host_only=True), CLEARANCE]
    session = Session()
    both.append(Cookie("__cf_bm", "B", "example.com"))
    session.remember_pass(shop, CHROME, None, cookies=both)
    assert session.pass_for(other, None), "every pass cookie counts where it is valid"
    session.drop_pass(session.pass_for(shop, None), shop)
    assert not session.all_cookies(None, CHROME) and not session.all_cookies()


def test_browsers_with_one_user_agent() -> None:
    """Brave and Chrome share a user agent, but a pass belongs to one of them only."""
    brave = Identity(CHROME.user_agent, {"sec-ch-ua": '"Brave";v="159"'})
    session = Session()
    session.remember_pass(SITE, brave, None, cookies=[CLEARANCE])
    assert session.all_cookies(None, brave) == (CLEARANCE,)
    assert not session.all_cookies(None, CHROME)
    refused = session.pass_for(SITE, None)
    wide = replace(refused, identity=CHROME, earned=refused.earned - 1)
    session._passes.append(wide)
    session.store([CLEARANCE], None, CHROME)
    session.drop_pass(refused, SITE)
    assert session._passes == [wide], "the pass of Chrome stays"
    assert not session.all_cookies(None, brave)
    assert session.all_cookies(None, CHROME) == (CLEARANCE,)


def test_order_follows_headless() -> None:
    """The engine order knows if this client or this request asks for a hidden browser."""
    seen: list[bool | None] = []

    def order(headless: bool | None) -> tuple[str, ...]:
        seen.append(headless)
        return ("curl_cffi",)

    plain = FakeHttp("curl_cffi", lambda method, url, _: make_response("curl_cffi", 200, "", url))
    with Engines(curl_cffi=plain), mock.patch.object(fallback, "default_order", order):
        Fetch().get(SITE)
        Fetch(headless=True).get(SITE)
        Fetch(headless=True).get(SITE, headless=False)
    assert seen == [None, True, False]


def test_headers_fit_the_request() -> None:
    """A page, a form and an API call get the headers a browser sends with them."""
    url, page = "https://shop.example.com:8443/api?x=1", "https://shop.example.com:8443/"
    assert natural_headers("GET", url, None) is None, "a first visit needs no extra headers"
    assert natural_headers("GET", url, {"X-Own": "1"}) == {"X-Own": "1"}
    form = natural_headers("POST", url, None)
    assert form == {"Sec-Fetch-Site": "same-origin", "Referer": page, "Origin": page[:-1]}
    call = natural_headers("POST", url, {"accept": "text/plain"}, json={})
    assert call["Sec-Fetch-Mode"] == "cors" and call["Upgrade-Insecure-Requests"] is None
    assert call["accept"] == "text/plain" and "Accept" not in call, "own headers win"
    for method, own in (("DELETE", None), ("GET", {"Accept": "application/json"})):
        assert natural_headers(method, url, own)["Sec-Fetch-Dest"] == "empty", method
    for start, relation in (
        ("https://www.example.com/a", "same-site"), ("https://search.test/?q=1", "cross-site"),
        ("https://shop.example.com:8443/b", "same-origin"),
    ):
        sent = natural_headers("GET", url, {"Referer": start})
        assert sent == {"Sec-Fetch-Site": relation, "Referer": start}, sent
    sent = natural_headers("GET", "HTTPS://Shop.Example.com:8443/", {"Referer": page})
    assert sent["Sec-Fetch-Site"] == "same-origin", "host names have no upper case"
    sent = natural_headers("POST", url, {"Origin": "null", "Accept": "application/JSON"})
    assert sent["Sec-Fetch-Site"] == "cross-site" and "Referer" not in sent, sent
    assert sent["Sec-Fetch-Mode"] == "cors" and sent["Origin"] == "null", sent


def test_broken_connection_is_tried_again() -> None:
    """A kept connection the site has closed costs nothing, but a form never goes out twice."""
    class Dropped(Exception):
        """What curl_cffi raises when the connection breaks."""

        code = 56

    def site(method: str, url: str, options: dict[str, Any]) -> Response:
        if len(fast.calls) == 1:
            raise Dropped("connection reset")
        return make_response("curl_cffi", 200, "page", url)

    fast = FakeHttp("curl_cffi", site)
    with Engines(curl_cffi=fast), mock.patch.object(router, "_RETRY_PAUSE", 0.0):
        assert Fetch().get(SITE).text == "page" and len(fast.calls) == 2
        fast.calls.clear()
        try:
            Fetch().post(SITE, data={"a": "1"})
        except FetchError:
            assert len(fast.calls) == 1
        else:
            raise AssertionError("the form may have reached the site")


def test_browsers_for_two_sites_run_side_by_side() -> None:
    """Different sites do not wait for each other, and never more browsers than allowed run."""
    running, most = [], []

    def slow(method: str, url: str, options: dict[str, Any]) -> Response:
        running.append(url)
        most.append(len(running))
        time.sleep(0.2)
        running.remove(url)
        host = url.split("/")[2]
        earned = Cookie("cf_clearance", "PASS", host, secure=True)
        return make_response("b", 200, "page", url, identity=CHROME, cookie_list=(earned,))

    for allowed in (1, 2):
        most.clear()
        browser = FakeBrowser("seleniumbase", slow)
        with (
            Engines(curl_cffi=FakeHttp("curl_cffi", needs_pass), seleniumbase=browser),
            mock.patch.object(router, "BROWSER_SLOTS", threading.BoundedSemaphore(allowed)),
        ):
            fetch = Fetch(remember=False)
            threads = [
                threading.Thread(target=fetch.get, args=(f"https://{name}.test/",))
                for name in ("one", "two", "three", "one")
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
        assert max(most) == allowed and len(browser.calls) == 3, (allowed, most)


def test_cancelled_task_ends_its_browser() -> None:
    """Cancelling an async request stops the browser and lets the next one start."""
    ended: list[bool] = []

    def stuck(method: str, url: str, options: dict[str, Any]) -> Response:
        ended.append(STOP.get().wait(10))
        raise RuntimeError("stopped")

    async def main() -> None:
        fetch = AsyncFetch()
        task = asyncio.create_task(fetch.get(SITE))
        while not browser.calls:
            await asyncio.sleep(0.01)
        task.cancel()
        await asyncio.wait([task])
        assert task.cancelled() and ended == [True]
        assert not fetch._session.gate(SITE, None).locked()
        with BROWSER_SLOTS:
            pass

    browser = FakeBrowser("seleniumbase", stuck)
    with Engines(curl_cffi=FakeHttp("curl_cffi", needs_pass), seleniumbase=browser):
        asyncio.run(main())


def test_pass_survives_a_restart() -> None:
    """A new client uses the pass of an earlier run, and forgets it when the site refuses it."""
    book = Path(os.environ["STEALTHPLEX_HOME"]) / "passes.json"
    proxy = "http://user:Secret9@proxy.test:80"

    def start(site: Callable[..., Response] = needs_pass, **settings: Any) -> tuple[int, str]:
        """Answer how many browsers a fresh client needed, and what it got."""
        browser = FakeBrowser("seleniumbase", passes)
        with Engines(curl_cffi=FakeHttp("curl_cffi", site), seleniumbase=browser):
            text = Fetch(**settings).get(SITE).text
        return len(browser.calls), text

    assert start(remember=False) == (1, "real GET") and not book.exists()
    assert start() == (1, "real GET") and start() == (0, "real GET")
    assert start(proxy=proxy) == (1, "real GET"), "a pass counts only for its address"
    assert start(proxy=proxy) == (0, "real GET")
    text = book.read_text(encoding="utf-8")
    assert "Secret9" not in text and "proxy.test" not in text and "PASS" in text
    if os.name != "nt":
        assert book.stat().st_mode & 0o077 == 0, "only this user may read it"

    def refuse(method: str, url: str, options: dict[str, Any]) -> Response:
        return needs_pass(method, url, {"cookie_list": ()})

    with Engines(curl_cffi=FakeHttp("curl_cffi", refuse)):
        assert Fetch().get(SITE).blocked
    assert start()[0] == 1, "a refused pass is gone"
    saved = json.loads(book.read_text(encoding="utf-8"))
    for entry in chain.from_iterable(saved["passes"].values()):
        entry["until"] = time.time() - 1
    book.write_text(json.dumps(saved), encoding="utf-8")
    assert start()[0] == 1, "an old pass is not used"
    for entry in ('{"until": 9e9}', '[{"until": 9e9}]', "[7]", "null"):
        for head in ('"salt": "x"', '"format": 2, "salt": "x"'):
            book.write_text(f'{{{head}, "passes": {{"example.com": {entry}}}}}', encoding="utf-8")
            assert start() == (1, "real GET") and start() == (0, "real GET"), (head, entry)
    for broken in ("", "[]"):
        book.write_text(broken, encoding="utf-8")
        assert start() == (1, "real GET"), broken


def test_saved_passes_fit_their_site() -> None:
    """Only live passes of a site are kept for it, and two subdomains keep their own."""
    def own(host: str, value: str = "1", **more: Any) -> Cookie:
        """Return a pass for one host."""
        return Cookie("datadome", value, host, host_only=True, **more)

    with tempfile.TemporaryDirectory() as tmp:
        book = Path(tmp) / "passes.json"

        def later(url: str) -> Pass | None:
            """Ask as the next run of the program would."""
            return Session(Passbook(book)).pass_for(url, None)

        one, two = "https://one.site.test/", "https://two.site.test/"
        old = own("two.site.test", expires=time.time() - 9)
        session = Session(Passbook(book))
        session.remember_pass(one, CHROME, None, None, [own("one.site.test"), old])
        assert later(one) and not later(two), "an expired cookie takes nothing away"
        session.remember_pass(two, FIREFOX, None, None, [own("two.site.test")])
        assert later(one).identity == CHROME and later(two).identity == FIREFOX
        session.remember_pass(one, CHROME, None, None, [own("one.site.test"), own("cdn.test")])
        assert not later("https://cdn.test/"), "a pass of another site does not belong here"
        landed = "https://target.test/page"
        session.remember_pass("https://short.test/go", CHROME, None, landed, [own("target.test")])
        assert later(landed)

        refused = session.pass_for(one, None)
        session.remember_pass(one, FIREFOX, None, None, [own("one.site.test", "NEW")])
        session.drop_pass(refused, one)
        assert later(one).identity == FIREFOX, "the refused pass was an older one"
        session.drop_pass(session.pass_for(one, None), one)
        assert not later(one) and later(two), "only the refused pass is gone"


def test_saved_pass_is_refused_as_a_whole() -> None:
    """A refused pass is gone with the cookies of all its domains, in whatever order they came."""
    url, host = "https://a.example.com/", "a.example.com"
    cookies = [Cookie("datadome", "1", host, host_only=True), CLEARANCE]
    with tempfile.TemporaryDirectory() as tmp:
        book = Passbook(Path(tmp) / "passes.json")
        Session(book).remember_pass(url, CHROME, None, None, cookies)
        ticks = iter(range(1000))
        with mock.patch("StealthPlex.session.time.monotonic", lambda: float(next(ticks))):
            session = Session(book)
            session.drop_pass(session.pass_for(url, None), url)
            assert session.pass_for(url, None) is None
        assert not session.all_cookies(None, CHROME)


def test_saved_pass_is_never_newer() -> None:
    """What a redirect has just earned beats a pass that an earlier run had saved."""
    landed = "https://target.test/page"
    with tempfile.TemporaryDirectory() as tmp:
        book = Passbook(Path(tmp) / "passes.json")
        old = [Cookie("datadome", "1", "target.test", host_only=True)]
        Session(book).remember_pass(landed, CHROME, None, None, old)
        session = Session(book)
        session.remember_pass("https://short.test/go", FIREFOX, None, landed)
        assert session.pass_for(landed, None).identity == FIREFOX


def test_pass_is_saved_before_others_may_drop_it() -> None:
    """While a pass is written down others may read it, but not take it for the refused one."""
    free: list[bool] = []

    class _Book(Passbook):
        def save(self, *_: Any) -> None:
            """Note if another thread could read the passes now, and if it could drop one."""
            def look() -> None:
                for lock in (session._lock, session._book_lock):
                    free.append(lock.acquire(blocking=False))
                    if free[-1]:
                        lock.release()

            other = threading.Thread(target=look)
            other.start()
            other.join()

    with tempfile.TemporaryDirectory() as tmp:
        session = Session(_Book(Path(tmp) / "passes.json"))
        session.remember_pass(SITE, CHROME, None, None, [CLEARANCE])
    assert free == [True, False], free


def test_event_loop_goes_on_while_passes_are_saved() -> None:
    """Another program may keep the saved passes locked; other tasks do not wait for it."""
    busy, done = threading.Event(), threading.Event()
    in_time: list[bool] = []

    def slow(*_: Any) -> None:
        busy.set()
        in_time.append(done.wait(5))

    def refuses(method: str, url: str, options: dict[str, Any]) -> Response:
        return needs_pass(method, url, {"cookie_list": ()})

    async def get(fetch: AsyncFetch) -> None:
        busy.clear()
        done.clear()
        task = asyncio.create_task(fetch.get(SITE))
        while not busy.is_set() and not task.done():
            await asyncio.sleep(0.01)
        fetch._session.pass_for(SITE, None)
        done.set()
        await asyncio.wait([task])

    async def main() -> None:
        fetch = AsyncFetch()
        await get(fetch)
        fast.answer = refuses
        await get(fetch)

    fast, browser = FakeHttp("curl_cffi", needs_pass), FakeBrowser("seleniumbase", passes)
    with (
        Engines(curl_cffi=fast, seleniumbase=browser),
        mock.patch.object(Passbook, "save", slow),
        mock.patch.object(Passbook, "drop", slow),
    ):
        asyncio.run(main())
    assert len(in_time) >= 2 and all(in_time), in_time


def test_programs_share_the_saved_passes() -> None:
    """Passes that two programs save at the same time are all there afterwards."""
    program = (
        "import sys; from pathlib import Path; from StealthPlex.passbook import Passbook\n"
        "from StealthPlex.identity import Cookie, Identity\n"
        "book = Passbook(Path(sys.argv[1])); print('ready', flush=True); input()\n"
        "for n in range(15):\n"
        "    site = f'{sys.argv[2]}{n}.test'\n"
        "    proof = [Cookie('datadome', '1', site)]\n"
        "    book.save(site, 'http://h:1', Identity('A', {}), None, proof)\n"
    )
    root = str(Path(__file__).resolve().parents[1])
    env = dict(os.environ, PYTHONPATH=root, PYTHONDONTWRITEBYTECODE="1")
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "passes.json"
        programs = [
            subprocess.Popen(
                [sys.executable, "-c", program, str(path), name], env=env, text=True,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            )
            for name in "ab"
        ]
        for one in programs:
            assert one.stdout.readline().strip() == "ready"
        for one in programs:
            one.stdin.write("\n")
            one.stdin.flush()
        for one in programs:
            one.communicate(timeout=60)
            assert one.returncode == 0
        book = Passbook(path)
        missing = [
            f"{name}{n}" for name in "ab" for n in range(15)
            if not book.load(f"{name}{n}.test", "http://h:1")
        ]
        assert not missing, missing


def test_passbook_is_read_again_after_a_failure() -> None:
    """A file that could not be opened for a moment is neither forgotten nor overwritten."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "passes.json"
        book = Passbook(path)
        book.save("a.test", None, CHROME, None, [Cookie("datadome", "1", "a.test")])
        refused = mock.patch.object(Path, "read_bytes", side_effect=PermissionError("in use"))
        with refused, mock.patch("StealthPlex.passbook.time.sleep"):
            assert not book.load("a.test", None)
            book.save("b.test", None, CHROME, None, [Cookie("datadome", "1", "b.test")])
        assert book.load("a.test", None) and not book.load("b.test", None)


def test_next_http_engine_takes_over() -> None:
    """When the fast engine breaks after the check is passed, the next one sends the form."""
    answers = iter([True])

    def breaks(method: str, url: str, options: dict[str, Any]) -> Response:
        if next(answers, False):
            return needs_pass(method, url, {"cookie_list": ()})
        raise OSError("is_connect error: broken")

    first, second = FakeHttp("curl_cffi", breaks), FakeHttp("wreq", needs_pass)
    with Engines(curl_cffi=first, wreq=second, seleniumbase=FakeBrowser("seleniumbase", passes)):
        order = ["curl_cffi", "wreq", "seleniumbase"]
        answer = Fetch(fallback=order).request("POST", SITE, data={"a": "1"})
    assert answer.text == "real POST" and answer.engine == "curl_cffi"
    assert len(second.calls) == 1 and len(first.calls) == 3, (len(first.calls), len(second.calls))


def test_saved_cookies() -> None:
    """Expired cookies are not sent, and a cookie given for one request wins."""
    fast = FakeHttp("curl_cffi", lambda method, url, _: make_response("curl_cffi", 200, "", url))
    with Engines(curl_cffi=fast):
        fetch = Fetch()
        fetch._session.store([
            Cookie("old", "1", "example.com", expires=time.time() + 0.05),
            Cookie("sid", "SAVED", "example.com"),
            Cookie("sid", "ELSEWHERE", "other.test"),
        ])
        time.sleep(0.1)
        fetch.get(SITE, cookies={"sid": "MINE"})
    sent = [(c.name, c.value) for c in fast.calls[0][2]["cookie_list"]]
    assert sent == [("sid", "ELSEWHERE")], sent


def test_browser_starts_without_the_cookies_of_a_refusal() -> None:
    """Cookies that name a refused visitor would get the browser refused as well."""
    answers = {
        "/": (200, "<html>home</html>", ("sid", "_pxhd", "visid_incap_1")),
        "/shop": (403, '<div id="px-captcha"></div>', ("_pxhd", "seen")),
        "/own": (401, "<html>Members only</html>", ("csrf",)),
    }

    def site(method: str, url: str, _: dict[str, Any]) -> Response:
        path = "/" + url.rpartition("/")[2]
        status, text, names = answers[path]
        cookies = tuple(Cookie(name, path, "example.com") for name in names)
        return make_response("curl_cffi", status, text, url, cookie_list=cookies)

    fast, browser = FakeHttp("curl_cffi", site), FakeBrowser("seleniumbase", passes)
    with Engines(curl_cffi=fast, seleniumbase=browser):
        fetch = Fetch()
        for path in ("/", "/own", "/shop"):
            fetch.get(f"https://example.com{path}")
    given = {c.name: c.value for c in browser.calls[-1][2]["cookie_list"]}
    assert given == {"sid": "/", "csrf": "/own"}, given
    sent = {c.name: c.value for c in fast.calls[2][2]["cookie_list"]}
    assert sent == given | {"_pxhd": "/", "visid_incap_1": "/"}, sent


def test_own_cookie_wins_everywhere() -> None:
    """Saved cookies of other paths, or for https only, do not come back after a redirect."""
    fast, browser = FakeHttp("curl_cffi", needs_pass), FakeBrowser("seleniumbase", passes)
    with Engines(curl_cffi=fast, seleniumbase=browser):
        fetch = Fetch()
        fetch._session.store([
            Cookie("sid", "PATH", "shop.example.com", "/account", host_only=True),
            Cookie("sid", "SECURE", "example.com", secure=True),
        ])
        fetch.get("http://shop.example.com/", cookies={"sid": "MINE"})
    for engine in (fast, browser):
        sent = [c for c in engine.calls[0][2]["cookie_list"] if c.name == "sid"]
        assert not sent and engine.calls[0][2]["cookies"] == {"sid": "MINE"}, sent


def test_pass_goes_only_to_its_browser() -> None:
    """A second browser never gets the clearance cookie the first one earned."""
    def site(method: str, url: str, options: dict[str, Any]) -> Response:
        return needs_pass(method, url, {"cookie_list": ()})

    broken = {"now": False}

    def first(method: str, url: str, options: dict[str, Any]) -> Response:
        if broken["now"]:
            raise RuntimeError("crashed")
        return passes(method, url, options)

    one, two = FakeBrowser("seleniumbase", first), FakeBrowser("scrapling", passes)
    with Engines(curl_cffi=FakeHttp("curl_cffi", site), seleniumbase=one, scrapling=two):
        fetch = Fetch(fallback=["curl_cffi", "seleniumbase", "scrapling"])
        fetch._session.remember_pass(SITE, CHROME, None, None, [CLEARANCE], "seleniumbase")
        fetch._session.mark_browser_only(SITE, None)
        broken["now"] = True
        assert fetch.get(SITE).text == "<html>browser page</html>"
    assert [c.name for c in one.calls[0][2]["cookie_list"]] == ["cf_clearance"]
    assert one.calls[0][2]["identity"] == CHROME and two.calls[0][2]["identity"] is None
    assert not two.calls[0][2]["cookie_list"], two.calls[0][2]["cookie_list"]


def test_proxy_password_stays_secret() -> None:
    """Error texts never carry the proxy password."""
    def leak(method: str, url: str, options: dict[str, Any]) -> Response:
        raise RuntimeError(f"cannot use {options['proxy']}")

    with Engines(curl_cffi=FakeHttp("curl_cffi", leak)):
        try:
            Fetch(proxy="http://someone:p%40ss@proxy.test:8080").get(SITE)
        except EscalationExhausted as exc:
            assert "p%40ss" not in str(exc) and "someone" not in str(exc), str(exc)
    assert redact("bad p@ss here", "http://u:p%40ss@h:1") == "bad *** here"
    for proxy, text, clean in (
        ("http://bot:my pw@h:1", "x http://bot:my%20pw@h:1", "x http://***:***@h:1"),
        ("http://bob@h:1", "failed http://bob@h:1", "failed http://***@h:1"),
        ("http://bob:my pw@h:1", "auth bob:my%20pw@h:1", "auth ***:***@h:1"),
        ("http://alice:pa#ss@h:1", "failed http://alice:pa#ss@h:1", "failed http://***:***@h:1"),
        ("http://alice:pa?ss@h:1", "failed http://alice:pa?ss@h:1", "failed http://***:***@h:1"),
        ("http://alice:p%2Fss@h:1", "failed alice:p%2fss@h:1", "failed ***:***@h:1"),
        ("http://a:a@h:1", "password a at //a:a@h:1", "p***ssword *** ***t //***:***@h:1"),
        ("bob:pw@h:1", "the bobsled, bob:pw@h:1", "the bobsled, ***:***@h:1"),
        ("http://bob:pw@h:1", "{'username': 'Bob'} (bob)", "{'username': '***'} (***)"),
        ("http://h:1", "failed http://h:1", "failed http://h:1"),
        ("http://al:s3cr3t@h:1/a@b", "failed http://al:s3cr3t@h:1", "failed http://***:***@h:1"),
        ("http://al:s3/cr@h:1", "failed http://al:s3/cr@h:1", "failed http://***:***@h:1"),
        ("http://al:s3/cr@h:1/x@y", "failed http://al:s3/cr@h:1", "failed http://***:***@h:1"),
        ("http://al:s3cr3t@h:1?u=a@b", "failed http://al:s3cr3t@h:1", "failed http://***:***@h:1"),
        ("http://al:a@b@h:1", "a tab, al:a@b@h:1", "*** tab, ***:***@h:1"),
    ):
        assert redact(text, proxy) == clean, (proxy, redact(text, proxy))


def test_cookie_scope() -> None:
    """Cookies follow the browser rules for domain, path, secure and deletion."""
    url = "https://www.shop.co.uk/a/b"
    plain = parse_set_cookie("sid=1; HttpOnly", url)
    assert plain and plain.host_only and plain.path == "/a"
    assert not cookie_matches(plain, "https://api.shop.co.uk/a/x")
    wide = parse_set_cookie("x=1; Domain=.shop.co.uk; Path=/; Secure", url)
    assert wide and cookie_matches(wide, "https://api.shop.co.uk/")
    assert not cookie_matches(wide, "http://api.shop.co.uk/")
    assert not cookie_matches(wide, "https://evilshop.co.uk/")
    assert parse_set_cookie("x=1; Domain=co.uk", url) is None
    assert parse_set_cookie("x=1; Domain=other.com", url) is None


class Site(BaseHTTPRequestHandler):
    """Local test site; 127.0.0.1 and localhost play two different sites."""

    protocol_version = "HTTP/1.1"
    seen: list[tuple[str, str, str]] = []
    forms: list[str] = []

    def do_POST(self) -> None:
        """Take a form and redirect to a port nobody listens on."""
        Site.forms.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
        self.send_response(302)
        self.send_header("Location", f"http://127.0.0.1:{free_port()}/done")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self) -> None:
        """Set cookies, redirect to the other site, or answer with what arrived."""
        host = self.headers["Host"].split(":")[0]
        cookies = "; ".join(self.headers.get_all("Cookie") or [])
        Site.seen.append((host, self.path, cookies))
        port = self.server.server_port
        status, extra = 200, {}
        if self.path == "/login":
            status = 302
            extra = {"Set-Cookie": "sid=SECRET; Path=/", "Location": f"http://localhost:{port}/x"}
        elif self.path == "/logout":
            extra = {"Set-Cookie": "sid=; Path=/; Max-Age=0"}
        elif self.path == "/drop" and Site.seen.count((host, self.path, cookies)) == 1:
            self.close_connection = True
            return
        elif self.path == "/401":
            status = 401
        elif self.path == "/slow":
            time.sleep(2.0)
        name = "sec-ch-ua" if self.path == "/hints" else "User-Agent"
        body = self.headers.get(name, "").encode()
        self.send_response(status)
        for name, value in {"Content-Type": "text/html", **extra}.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        """Stay quiet."""


def free_port() -> int:
    """Return a port nobody listens on."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def check_form_and_pass(engine: str, one: str, two: str) -> None:
    """A form is sent once, and a redirect never carries the pass of another identity."""
    fetch = Fetch(fallback=[engine], remember=False)
    Site.forms.clear()
    try:
        fetch.post(f"{one}/order", data="charge=100")
    except FetchError as exc:
        assert "may have reached" in str(exc), (engine, str(exc))
    assert Site.forms == ["charge=100"], (engine, Site.forms)
    try:
        fetch.post(f"http://127.0.0.1:{free_port()}/", data="a=1")
    except EscalationExhausted:
        pass
    else:
        raise AssertionError(f"{engine} reached a closed port")
    theirs = Cookie("cf_clearance", "THEIRS", "localhost", host_only=True)
    fetch._session.remember_pass(two, CHROME, None, cookies=[theirs])
    fetch.get(f"{one}/login")
    assert Site.seen[-1] == ("localhost", "/x", ""), (engine, Site.seen[-1])
    fetch.get(f"{two}/x")
    assert Site.seen[-1][2] == "cf_clearance=THEIRS", (engine, Site.seen[-1])


def test_cloudscraper_threads() -> None:
    """Two threads never see each other's cookies, and a deleted cookie is gone."""
    if not is_importable("requests"):
        print("  skipped cloudscraper: requests is not installed")
        return
    from requests import Session as Scraper

    from StealthPlex.engines.cloudscraper import engine as module

    Scraper.create_scraper = classmethod(lambda cls: cls())
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    one = f"http://127.0.0.1:{server.server_port}"
    with server, mock.patch.object(module, "_cloudscraper_cls", lambda: Scraper):
        engine = module.CloudscraperEngine()
        scrapers = [engine.scraper]
        thread = threading.Thread(target=lambda: scrapers.append(engine.scraper))
        thread.start()
        thread.join()
        assert scrapers[0] is not scrapers[1] and engine.scraper is scrapers[0]
        login = engine.request("GET", f"{one}/login")
        assert [(c.name, c.domain) for c in login.cookie_list] == [("sid", "127.0.0.1")]
        gone = engine.request("GET", f"{one}/logout")
        assert gone.cookie_list[0].expires <= time.time(), gone.cookie_list
        server.shutdown()


def sent_headers(engine: Any, method: str, **options: Any) -> dict[str, str]:
    """Return the headers an engine sends, in their order, with its sync or async client."""
    seen, listener = list[bytes](), socket.create_server(("127.0.0.1", 0))

    def answer() -> None:
        client, _ = listener.accept()
        with client:
            seen.append(client.recv(65536))
            client.sendall(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")

    async def send() -> None:
        try:
            await engine.arequest(method, url, **options)
        finally:
            await engine.aclose()

    with listener:
        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{listener.getsockname()[1]}/"
        if "headers" in options:
            options["headers"] = natural_headers(
                method, url, options["headers"], json=options.get("json")
            )
        if Fetch is AsyncInThreads:
            asyncio.run(send())
        else:
            engine.request(method, url, **options)
        thread.join(5)
    lines = seen[0].split(b"\r\n\r\n")[0].decode().splitlines()[1:]
    return {name.lower(): value for name, value in (line.split(": ", 1) for line in lines)}


def test_wreq_sends_whole_browsers() -> None:
    """Without one header the others stay, and a pass of Firefox brings nothing of Chrome."""
    if not is_importable("wreq"):
        print("  skipped wreq: not installed")
        return
    engine = create_engine("wreq")
    usual = sent_headers(engine, "GET", headers={"X-Own": "1"})
    for name in ("Referer", "Accept-Language", "Upgrade-Insecure-Requests"):
        rest = sent_headers(engine, "GET", headers={"X-Own": "1", name: None})
        expected = {k: v for k, v in usual.items() if k not in (name.lower(), "host", "priority")}
        rest = {k: v for k, v in rest.items() if k not in ("host", "priority")}
        assert list(rest.items()) == list(expected.items()), (name, rest, expected)
    kept = sent_headers(engine, "GET", headers={"Referer": None}, default_headers=True)
    assert "sec-fetch-mode" in kept and "sec-ch-ua" in kept, kept
    plain = sent_headers(engine, "GET", headers={"X-Own": "1"}, default_headers=False)
    assert "sec-fetch-mode" not in plain, plain
    for method, extra in (("GET", {}), ("POST", {"json": {"a": 1}})):
        sent = sent_headers(
            engine, method, headers={}, identity=FIREFOX, cookies={"c": "1"}, **extra
        )
        assert sent["user-agent"] == FIREFOX.user_agent, sent
        assert not [name for name in sent if name.startswith("sec-ch-")], sent
        assert sent["accept-language"] == "en-US,en;q=0.5", sent
        names = [name for name in sent if name not in ("host", "connection")]
        assert names[:4] == ["user-agent", "accept", "accept-language", "accept-encoding"], names
    engine.close()


def test_headers_come_in_the_order_of_chrome() -> None:
    """Both HTTP engines send what Chrome sends, in its order, and nothing of their own."""
    brands = "sec-ch-ua sec-ch-ua-mobile sec-ch-ua-platform upgrade-insecure-requests x-own"
    sent = "sec-fetch-site sec-fetch-mode sec-fetch-user sec-fetch-dest"
    end = "accept-encoding accept-language cookie"
    page = f"host {brands} user-agent accept {sent} {end}"
    form = f"host content-length {brands} content-type user-agent origin accept {sent}"
    form += f" referer {end}"
    api = (
        "host content-length sec-ch-ua-platform x-own user-agent sec-ch-ua content-type "
        "sec-ch-ua-mobile accept origin sec-fetch-site sec-fetch-mode sec-fetch-dest referer "
        + end
    )
    hints = {"sec-ch-ua": '"Brave";v="1"', "sec-ch-ua-mobile": "?0", "sec-ch-ua-platform": '"A"'}
    passed = Identity(CHROME.user_agent, hints)
    for name in ("curl_cffi", "wreq"):
        if not is_importable(name):
            print(f"  skipped {name}: not installed")
            continue
        engine = create_engine(name)
        for method, expected, identity, body in (
            ("GET", page, None, {}), ("POST", form, None, {"data": {"a": "1"}}),
            ("POST", api, None, {"json": {"a": 1}}), ("POST", api, passed, {"json": {"a": 1}}),
        ):
            sent = sent_headers(
                engine, method, headers={"X-Own": "1"}, cookies={"c": "1"}, identity=identity,
                **body,
            )
            # wreq sends one header more on a connection without HTTP/2.
            got = [name for name in sent if name != "priority"]
            assert " ".join(got) == expected, (name, method, got)
        engine.close()


def test_real_http_engines() -> None:
    """Real HTTP engines keep cookies on their own site and send the pass identity."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    one = f"http://127.0.0.1:{server.server_port}"
    two = f"http://localhost:{server.server_port}"
    try:
        for engine in ("curl_cffi", "wreq"):
            if not is_importable(engine):
                print(f"  skipped {engine}: not installed")
                continue
            Site.seen.clear()
            fetch = Fetch(fallback=[engine], remember=False)
            first = fetch.get(f"{one}/login", cookies={"only": "here"})
            assert first.url.startswith(two) and first.headers, (engine, first.url, first.headers)
            assert Site.seen[-1][2] == "", f"{engine} leaked {Site.seen[-1]}"
            fetch.get(f"{one}/home")
            assert Site.seen[-1][2] == "sid=SECRET", (engine, Site.seen[-1])
            fetch.get(f"{two}/other")
            assert Site.seen[-1][2] == "", f"{engine} leaked {Site.seen[-1]}"
            assert fetch.get(f"{one}/logout").cookies == {}, engine
            fetch.get(f"{one}/home")
            assert Site.seen[-1][2] == "", (engine, Site.seen[-1])
            assert f"Chrome/{chrome.CHROME_VERSION}." in fetch.get(f"{one}/ua").text, engine
            assert fetch.get(f"{one}/hints").text == chrome.brands(chrome.CHROME_VERSION), engine
            mine = fetch.get(f"{one}/ua", headers={"User-Agent": "me"})
            assert mine.text == "me", (engine, mine.text)
            fetch._session.remember_pass(one, CHROME, None)
            assert fetch.get(f"{one}/ua").text == CHROME.user_agent, engine
            assert not fetch.get(f"{one}/login", allow_redirects=False).url.startswith(two)
            direct = create_engine(engine).request("GET", f"{one}/login", allow_redirects=None)
            assert direct.url.startswith(two), (engine, direct.url)
            started = time.monotonic()
            try:
                fetch.get(f"{one}/slow", timeout=0.3)
            except EscalationExhausted:
                assert time.monotonic() - started < 1.5, engine
            else:
                raise AssertionError(f"{engine} ignored the timeout")
            fetch.get(f"{one}/find?a=1", params={"b": "2 3"})
            assert Site.seen[-1][1] in ("/find?a=1&b=2+3", "/find?a=1&b=2%203"), Site.seen[-1]
            assert fetch.get(f"{one}/drop").status_code == 200, engine
            answer = fetch.get(f"{one}/401")
            assert answer.status_code == 401 and not answer.blocked, engine
            check_form_and_pass(engine, one, two)
    finally:
        server.shutdown()


def test_http_engines_never_wait_forever() -> None:
    """Without a timeout from the caller a stalled site still ends the request."""
    class Stop(Exception):
        """Raised instead of sending."""

    seen: list[float] = []

    class Upstream:
        """Takes the place of the session or client of an engine."""

        def request(self, *_: object, **options: Any) -> None:
            """Note the timeout that would be used."""
            limit = options["timeout"]
            if isinstance(limit, tuple):
                assert limit[0] <= CONNECT_TIMEOUT
            seen.append(sum(limit) if isinstance(limit, tuple) else limit.total_seconds())
            raise Stop

    for name, attribute in (("curl_cffi", "_session"), ("wreq", "_client")):
        if not is_importable(name):
            continue
        engine = create_engine(name)
        setattr(engine, attribute, Upstream())
        for timeout in (None, 5.0):
            try:
                engine.request("GET", SITE, timeout=timeout)
            except Stop:
                pass
        assert seen[-2:] == [HTTP_TIMEOUT, 5.0], (name, seen)


def test_inside_asyncio() -> None:
    """The sync client also works while an event loop runs, as in notebooks."""
    async def main() -> Response:
        with Engines(
            curl_cffi=FakeHttp("curl_cffi", needs_pass),
            seleniumbase=FakeBrowser("seleniumbase", passes),
        ):
            return FallbackClient().get(SITE)

    assert asyncio.run(main()).text == "real GET"


def test_browser_is_set_up_only_when_needed() -> None:
    """A page that comes over fast HTTP never looks for a browser or downloads one."""
    fast, browser = FakeHttp("curl_cffi", needs_pass), FakeBrowser("seleniumbase", passes)
    plain = FakeHttp("curl_cffi", lambda method, url, _: make_response("curl_cffi", 200, "x", url))
    with Engines(curl_cffi=plain, seleniumbase=browser):
        Fetch().get(SITE)
    assert not provision.ensure_browser.called
    with Engines(curl_cffi=fast, seleniumbase=browser):
        fetch = Fetch(headless=True)
        provision.ensure_browser.side_effect = lambda *_, **__: browser.calls.append("setup")
        fetch.get(SITE)
        fetch.get(SITE)
    assert browser.calls[0] == "setup" and len(browser.calls) == 2, browser.calls
    assert provision.ensure_browser.call_args.kwargs == {"window": False}


def test_failed_setup_still_tries_what_is_there() -> None:
    """Without a new browser the old ones are tried, and the error says what helps."""
    def broken(method: str, url: str, options: dict[str, Any]) -> Response:
        raise FetchError("no window")

    help_text = "run: sudo apt-get install xvfb"
    for fast in ({}, {"curl_cffi": FakeHttp("curl_cffi", needs_pass)}):
        provision.ensure_browser.side_effect = BrowserUnavailable(help_text)
        with Engines(**fast, seleniumbase=FakeBrowser("seleniumbase", passes)):
            assert not Fetch(remember=False).get(SITE).blocked
    with Engines(seleniumbase=FakeBrowser("seleniumbase", broken)):
        try:
            Fetch().get(SITE)
        except EscalationExhausted as exc:
            assert help_text in str(exc) and "no window" in str(exc)
        else:
            raise AssertionError("no engine could load the page")


def test_new_browser_changes_the_order() -> None:
    """Brave, set up during the request, leads the browsers of a server at once."""
    names = ("camoucat", "seleniumbase")
    engines = {name: FakeBrowser(name, passes) for name in names}
    there: list[str] = []
    provision.ensure_browser.side_effect = lambda *_, **__: there.append("/brave")
    with (
        mock.patch.object(fallback, "without_display", return_value=True),
        mock.patch.object(fallback, "find_brave", side_effect=lambda: there and there[0]),
        Engines(curl_cffi=FakeHttp("curl_cffi", needs_pass), **engines),
    ):
        response = Fetch().get(SITE)
    assert response.attempts == ("curl_cffi", "seleniumbase", "curl_cffi"), response.attempts


def test_messages_tell_what_happens() -> None:
    """Messages name the site and the check, and stay silent in a log unless asked for."""
    def refused(method: str, url: str, options: dict[str, Any]) -> Response:
        return needs_pass(method, url, {"cookie_list": ()})

    secret = "http://ann:pa55@proxy.test:80"
    for progress, answer, expected in (
        (None, passes, None),
        (False, passes, None),
        (True, passes, "shop.example.com: check passed"),
        (True, refused, "shop.example.com: the browser did not get the page"),
    ):
        fast, browser = FakeHttp("curl_cffi", needs_pass), FakeBrowser("seleniumbase", answer)
        with (
            Engines(curl_cffi=fast, seleniumbase=browser),
            mock.patch.object(sys, "stderr", io.StringIO()) as shown,
        ):
            Fetch(progress=progress, proxy=secret, remember=False).get(f"{SITE}?key=123")
        text = shown.getvalue()
        if expected is None:
            assert text == "", text
            continue
        assert "shop.example.com: Cloudflare check, opening a browser" in text, text
        assert expected in text and "pa55" not in text and "123" not in text, text


def main() -> None:
    """Run every check with Fetch and AsyncFetch, or with one of them: sync or async."""
    checks = [(name, check) for name, check in globals().items() if name.startswith("test_")]
    kinds = {"sync": Fetch, "async": AsyncInThreads}
    for kind in [kinds[name] for name in sys.argv[1:]] or kinds.values():
        globals()["Fetch"] = kind
        for name, check in checks:
            with (
                tempfile.TemporaryDirectory() as home,
                mock.patch.dict(os.environ, {"STEALTHPLEX_HOME": home}),
                mock.patch.object(provision, "ensure_browser"),
            ):
                check()
            print(f"ok {kind.__name__} {name}")
    print("Client checks passed.")


if __name__ == "__main__":
    main()
