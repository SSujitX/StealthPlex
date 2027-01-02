from __future__ import annotations

from importlib.util import find_spec
from typing import Any, Protocol

from StealthPlex.identity import Cookie, Identity
from StealthPlex.response import Response
from StealthPlex.types import EngineId, EngineKind

BROWSER_OPTIONS = frozenset({"headless", "solve_captcha", "solve_cloudflare"})
HTTP_TIMEOUT = 30.0
CONNECT_TIMEOUT = 10.0


class Engine(Protocol):
    """Engine adapter for fallback chain; id, kind, installed check, request method."""

    @property
    def id(self) -> EngineId:
        """Engine identifier string."""
        ...

    @property
    def kind(self) -> EngineKind:
        """Return "http" for fast clients and "browser" for real browsers."""
        ...

    def installed(self) -> bool:
        """True when optional dependency is importable; must be fast."""
        ...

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
        **kwargs: Any,
    ) -> Response:
        """Perform one request; ``cookie_list`` is scoped, ``cookies`` is for url only."""
        ...


def is_importable(package: str) -> bool:
    """True if package is installed, without the cost of importing it."""
    try:
        return find_spec(package) is not None
    except (ImportError, ValueError):
        return False


def merge_identity(
    headers: dict[str, str | None] | None, identity: Identity | None
) -> dict[str, str | None] | None:
    """Put the identity that earned a pass over the request headers."""
    if identity is None:
        return headers
    own = {"User-Agent": identity.user_agent, **identity.headers}
    taken = {name.lower() for name in own}
    return {k: v for k, v in (headers or {}).items() if k.lower() not in taken} | own
