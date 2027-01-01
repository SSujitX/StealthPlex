"""Checks the smart client with fake engines and a local server. Run: uv run test_client.py."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from StealthPlex import Fetch
from StealthPlex.cookies import cookie_matches, parse_set_cookie
from StealthPlex.engines import registry
from StealthPlex.engines.base import is_importable
from StealthPlex.exceptions import EscalationExhausted, FetchError
from StealthPlex.identity import Cookie, Identity
from StealthPlex.network import redact
from StealthPlex.response import Response

CHALLENGE = "<title>Just a moment...</title><script>window._cf_chl_opt={cType:'managed'}</script>"
CHROME = Identity("Mozilla/5.0 Chrome/159.0.0.0", {"sec-ch-ua": '"Chromium";v="159"'})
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
        elif self.path == "/401":
            status = 401
        body = self.headers.get("User-Agent", "").encode()
        self.send_response(status)
        for name, value in {"Content-Type": "text/html", **extra}.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_: object) -> None:
        """Stay quiet."""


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
            fetch = Fetch(fallback=[engine])
            first = fetch.get(f"{one}/login", cookies={"only": "here"})
            assert first.url.startswith(two) and first.headers, (engine, first.url, first.headers)
            assert Site.seen[-1][2] == "", f"{engine} leaked {Site.seen[-1]}"
            fetch.get(f"{one}/home")
            assert Site.seen[-1][2] == "sid=SECRET", (engine, Site.seen[-1])
            fetch.get(f"{two}/other")
            assert Site.seen[-1][2] == "", f"{engine} leaked {Site.seen[-1]}"
            fetch.get(f"{one}/logout")
            fetch.get(f"{one}/home")
            assert Site.seen[-1][2] == "", (engine, Site.seen[-1])
            fetch._session.remember_pass(one, CHROME, None)
            assert fetch.get(f"{one}/ua").text == CHROME.user_agent, engine
            assert not fetch.get(f"{one}/login", allow_redirects=False).url.startswith(two)
            answer = fetch.get(f"{one}/401")
            assert answer.status_code == 401 and not answer.blocked, engine
    finally:
        server.shutdown()


def test_inside_asyncio() -> None:
    """The sync client also works while an event loop runs, as in notebooks."""
    async def main() -> Response:
        with Engines(
            curl_cffi=FakeHttp("curl_cffi", needs_pass),
            seleniumbase=FakeBrowser("seleniumbase", passes),
        ):
            return Fetch().get(SITE)

    assert asyncio.run(main()).text == "real GET"


def main() -> None:
    """Run every check in this file."""
    for name, check in list(globals().items()):
        if name.startswith("test_") and callable(check):
            check()
            print(f"ok {name}")
    print("Client checks passed.")


if __name__ == "__main__":
    main()
