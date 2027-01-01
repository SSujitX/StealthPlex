from __future__ import annotations

import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from StealthPlex.cookies import cookie_matches, domain_matches, host_of
from StealthPlex.identity import Cookie, Identity

PASS_COOKIES = frozenset(
    {"cf_clearance", "datadome", "_abck", "reese84", "_px3", "aws-waf-token", "kp_uidz"}
)
_BROWSER_ONLY_SECONDS = 1800.0


@dataclass(frozen=True, slots=True)
class Pass:
    """A passed check: the identity that earned it, where it counts and since when."""

    domain: str
    host_only: bool
    proxy: str | None
    identity: Identity
    earned: float = field(default_factory=time.monotonic)

    def covers(self, url: str, proxy: str | None) -> bool:
        """True if this pass counts for url when sent through proxy."""
        same_exit = self.proxy == proxy
        return same_exit and domain_matches(host_of(url), self.domain, host_only=self.host_only)


class Session:
    """Cookies, earned passes and browser-only hosts of one client; thread safe."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._cookies: dict[tuple[str, str, str], Cookie] = {}
        self._passes: list[Pass] = []
        self._browser_only: dict[tuple[str, str | None], float] = {}

    def store(self, cookies: Iterable[Cookie]) -> None:
        """Save cookies under their own domain; an expired one deletes the saved one."""
        now = time.time()
        with self._lock:
            for cookie in cookies:
                key = (cookie.domain, cookie.path, cookie.name)
                if cookie.expires is not None and cookie.expires <= now:
                    self._cookies.pop(key, None)
                else:
                    self._cookies[key] = cookie

    def cookies_for(self, url: str) -> tuple[Cookie, ...]:
        """Return the saved cookies that belong to url, longest path first."""
        now = time.time()
        with self._lock:
            live = [c for c in self._cookies.values() if c.expires is None or c.expires > now]
        found = [cookie for cookie in live if cookie_matches(cookie, url)]
        return tuple(sorted(found, key=lambda cookie: -len(cookie.path)))

    def all_cookies(self) -> tuple[Cookie, ...]:
        """Return every saved cookie with its scope, for engines that follow redirects."""
        with self._lock:
            return tuple(self._cookies.values())

    def remember_pass(self, url: str, identity: Identity, proxy: str | None) -> None:
        """Save which identity passed the check of url."""
        earned = next((c for c in self.cookies_for(url) if c.name.lower() in PASS_COOKIES), None)
        domain = earned.domain if earned else host_of(url)
        host_only = earned.host_only if earned else True
        with self._lock:
            self._passes = [p for p in self._passes if not p.covers(url, proxy)]
            self._passes.append(Pass(domain, host_only, proxy, identity))

    def pass_for(self, url: str, proxy: str | None) -> Pass | None:
        """Return the newest pass that counts for url, if any."""
        with self._lock:
            return next((p for p in reversed(self._passes) if p.covers(url, proxy)), None)

    def drop_pass(self, refused: Pass, url: str) -> None:
        """Forget a pass the site refused, with its cookies; a newer pass stays."""
        with self._lock:
            if refused not in self._passes:
                return
            self._passes.remove(refused)
            for cookie in self.cookies_for(url):
                if cookie.name.lower() in PASS_COOKIES:
                    self._cookies.pop((cookie.domain, cookie.path, cookie.name), None)

    def mark_browser_only(self, url: str, proxy: str | None) -> None:
        """Remember that only a browser gets through to this host for now."""
        with self._lock:
            until = time.monotonic() + _BROWSER_ONLY_SECONDS
            self._browser_only[(host_of(url), proxy)] = until

    def is_browser_only(self, url: str, proxy: str | None) -> bool:
        """True if fast HTTP was useless for this host a short while ago."""
        with self._lock:
            return self._browser_only.get((host_of(url), proxy), 0.0) > time.monotonic()
