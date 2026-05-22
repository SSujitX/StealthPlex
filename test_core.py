"""Run: uv run test_core.py."""

from __future__ import annotations

from typing import Any

import StealthPlex.factory as factory
from StealthPlex import Fetch
from StealthPlex.exceptions import EngineUnavailable, FetchConfigError
from StealthPlex.fallback import should_escalate
from StealthPlex.fallback_client import FallbackClient
from StealthPlex.response import Response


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


class _MissingCurlCffiProxy:
    """Proxy constructor that behaves like a missing optional extra."""

    def __init__(self) -> None:
        raise ModuleNotFoundError("No module named 'curl_cffi'")


def test_missing_extra_error() -> None:
    """Missing bound-engine imports become EngineUnavailable."""
    original: Any = factory.CurlCffiProxy
    factory.CurlCffiProxy = _MissingCurlCffiProxy
    try:
        factory.Fetch(engine="curl_cffi")
    except EngineUnavailable as exc:
        assert exc.engine == "curl_cffi"
    else:
        raise AssertionError("missing curl_cffi should raise EngineUnavailable")
    finally:
        factory.CurlCffiProxy = original


def test_block_heuristic_ignores_normal_pages() -> None:
    """Ordinary redirects and page copy do not escalate."""
    assert not should_escalate(_response(status_code=307))
    assert not should_escalate(
        _response(text="Sign in to the monthly coding challenge.")
    )
    assert not should_escalate(_response(url="https://example.test/login"))


def test_block_heuristic_keeps_specific_signals() -> None:
    """Specific anti-bot signals still escalate."""
    assert should_escalate(_response(status_code=403))
    assert should_escalate(_response(text="Cloudflare Ray ID: abc123"))
    assert should_escalate(
        _response(url="https://example.test/cdn-cgi/challenge-platform/x")
    )


def main() -> None:
    """Run core checks that do not require engine extras."""
    test_default_fetch()
    test_boolean_fallback_error()
    test_missing_extra_error()
    test_block_heuristic_ignores_normal_pages()
    test_block_heuristic_keeps_specific_signals()
    print("Core checks passed.")


if __name__ == "__main__":
    main()
