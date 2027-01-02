"""Run: uv run tests/test_core.py."""

from __future__ import annotations

from typing import Any
from unittest import mock

import StealthPlex.chrome as chrome
import StealthPlex.factory as factory
import StealthPlex.fallback as fallback
from StealthPlex import AsyncFetch, Fetch
from StealthPlex.engines.registry import installed_engine_ids
from StealthPlex.exceptions import EngineUnavailable, FetchConfigError
from StealthPlex.fallback import should_escalate
from StealthPlex.fallback_client import FallbackClient
from StealthPlex.response import Response
from StealthPlex.types import DEFAULT_FALLBACK


def _response(
    *,
    status_code: int = 200,
    text: str = "",
    url: str = "https://example.test/page",
) -> Response:
    """Return a fallback Response for heuristic checks."""
    return Response(
        status_code=status_code,
        headers={},
        content=text.encode(),
        text=text,
        url=url,
        cookies={},
        engine="curl_cffi",
        handle=None,
    )


def test_default_fetch() -> None:
    """Fetch() selects the default fallback client."""
    assert isinstance(Fetch(), FallbackClient)


def test_boolean_fallback_error() -> None:
    """fallback=True points callers back to Fetch()."""
    try:
        Fetch(fallback=True)
    except FetchConfigError as exc:
        assert "Fetch()" in str(exc)
    else:
        raise AssertionError("fallback=True should raise FetchConfigError")
    for wrong in (
        lambda: AsyncFetch(fallback=True),
        lambda: Fetch(engine="curl_cffi", browser_timeout=10.0),
        lambda: Fetch(engine="curl_cffi", remember=False),
        lambda: Fetch(engine="curl_cffi", progress=False),
    ):
        try:
            wrong()
        except FetchConfigError:
            continue
        raise AssertionError("a setting without effect should raise FetchConfigError")


def test_every_installed_engine_can_be_bound() -> None:
    """Fetch(engine=...) works with the installed version of every engine."""
    for engine in installed_engine_ids():
        handle = Fetch(engine=engine)
        assert handle.id == engine and handle.installed(), engine


class _MissingCurlCffiProxy:
    """Proxy constructor that behaves like a missing optional extra."""

    def __init__(self) -> None:
        raise ModuleNotFoundError("No module named 'curl_cffi'")


def test_missing_extra_error() -> None:
    """Missing bound-engine imports become EngineUnavailable."""
    original: Any = factory._PROXIES["curl_cffi"]
    factory._PROXIES["curl_cffi"] = _MissingCurlCffiProxy
    try:
        factory.Fetch(engine="curl_cffi")
    except EngineUnavailable as exc:
        assert exc.engine == "curl_cffi"
    else:
        raise AssertionError("missing curl_cffi should raise EngineUnavailable")
    finally:
        factory._PROXIES["curl_cffi"] = original


def test_block_heuristic_ignores_normal_pages() -> None:
    """Ordinary redirects and page copy do not escalate."""
    assert not should_escalate(_response(status_code=307))
    assert not should_escalate(
        _response(text="Sign in to the monthly coding challenge.")
    )
    assert not should_escalate(_response(url="https://example.test/login"))
    assert not should_escalate(_response(text="Cloudflare Ray ID: abc123"))
    assert not should_escalate(_response(text="How to fix an access denied error"))


def test_block_heuristic_keeps_specific_signals() -> None:
    """Specific anti-bot signals still escalate."""
    assert should_escalate(_response(status_code=403))
    assert should_escalate(_response(status_code=403, text="window._cf_chl_opt = {};"))


def test_no_engine_can_lift_an_ip_ban() -> None:
    """An IP ban or a rate limit does not start more engines."""
    assert not should_escalate(_response(status_code=403, text="error code: 1006"))
    assert not should_escalate(_response(status_code=429))


def test_quick_requests_name_todays_chrome() -> None:
    """The names are mixed as Chromium mixes them; both were read from real browsers."""
    assert chrome.brands(154) == (
        '"Chromium";v="154", "Google Chrome";v="154", "Not A(Brand";v="99"'
    )
    assert chrome.brands(159) == (
        '"Google Chrome";v="159", "Not/A)Brand";v="8", "Chromium";v="159"'
    )
    assert "image/jxl,image/avif" in chrome.page_accept(159)
    assert "image/jxl" not in chrome.page_accept(155)
    sent = chrome.as_chrome({"accept": "application/json", "Sec-Fetch-User": None})
    assert f"Chrome/{chrome.CHROME_VERSION}.0.0.0" in sent["User-Agent"]
    assert sent["accept"] == "application/json" and "Accept" not in sent
    assert sent["Sec-Fetch-User"] is None
    for own in ({"user-agent": "me"}, {"Sec-CH-UA": '"Me";v="1"'}):
        assert chrome.as_chrome(own) == own, "the caller is somebody else"


def test_browser_order_on_a_server() -> None:
    """Without a screen Brave leads unless it must stay hidden; Scrapling needs a Chrome."""
    fast, brave = ("curl_cffi", "wreq"), "/opt/brave.com/brave/brave"
    brave_first = (*fast, "seleniumbase", "camoucat")
    brave_later = (*fast, "camoucat", "seleniumbase")
    for no_screen, path, chrome, headless, expected in (
        (True, brave, True, None, brave_first),
        (True, brave, False, False, brave_first),
        (True, brave, True, True, brave_later),
        (True, None, True, None, brave_later),
        (False, brave, True, None, DEFAULT_FALLBACK),
        (False, None, True, True, DEFAULT_FALLBACK),
        (False, brave, False, None, brave_first),
    ):
        with (
            mock.patch.object(fallback, "without_display", return_value=no_screen),
            mock.patch.object(fallback, "find_brave", return_value=path),
            mock.patch.object(fallback, "has_chrome", return_value=chrome),
        ):
            order = fallback.default_order(headless)
        assert order == expected, (no_screen, path, chrome, headless)


def main() -> None:
    """Run core checks that do not require engine extras."""
    test_default_fetch()
    test_boolean_fallback_error()
    test_every_installed_engine_can_be_bound()
    test_missing_extra_error()
    test_block_heuristic_ignores_normal_pages()
    test_block_heuristic_keeps_specific_signals()
    test_no_engine_can_lift_an_ip_ban()
    test_browser_order_on_a_server()
    print("Core checks passed.")


if __name__ == "__main__":
    main()
