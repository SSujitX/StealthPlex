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
# These cookies count only for the IP address they were given to.
_EXIT_COOKIES = PASS_COOKIES | {"__cf_bm"}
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
        self._cookies: dict[tuple[str | None, str, str, str], Cookie] = {}
        self._passes: list[Pass] = []
        self._browser_only: dict[tuple[str, str | None], float] = {}

    @staticmethod
    def _key(cookie: Cookie, proxy: str | None) -> tuple[str | None, str, str, str]:
        """Return where a cookie is kept; passes are kept apart for every proxy."""
        exit_ = proxy if cookie.name.lower() in _EXIT_COOKIES else None
        return (exit_, cookie.domain, cookie.path, cookie.name)

    def store(self, cookies: Iterable[Cookie], proxy: str | None = None) -> None:
        """Save cookies under their own domain; an expired one deletes the saved one."""
        now = time.time()
        with self._lock:
            for cookie in cookies:
                key = self._key(cookie, proxy)
                if cookie.expires is not None and cookie.expires <= now:
                    self._cookies.pop(key, None)
                else:
                    self._cookies[key] = cookie

    def all_cookies(self, proxy: str | None = None) -> tuple[Cookie, ...]:
        """Return every live cookie with its scope, for engines that follow redirects."""
        now = time.time()
        with self._lock:
            return tuple(
                cookie
                for key, cookie in self._cookies.items()
                if key == self._key(cookie, proxy)
                and (cookie.expires is None or cookie.expires > now)
            )

    def cookies_for(self, url: str, proxy: str | None = None) -> tuple[Cookie, ...]:
        """Return the live cookies that belong to url, longest path first."""
        found = [c for c in self.all_cookies(proxy) if cookie_matches(c, url)]
        return tuple(sorted(found, key=lambda cookie: -len(cookie.path)))

    def remember_pass(
        self, url: str, identity: Identity, proxy: str | None, landed: str | None = None
    ) -> None:
        """Save which identity passed the check of url, also where a redirect landed."""
        landed = landed or url
        saved = self.cookies_for(landed, proxy)
        earned = next((c for c in saved if c.name.lower() in PASS_COOKIES), None)
        domain = earned.domain if earned else host_of(landed)
        new = [Pass(domain, earned.host_only if earned else True, proxy, identity)]
        if not new[0].covers(url, proxy):
            new.append(Pass(host_of(url), True, proxy, identity, new[0].earned))
        with self._lock:
            old = [p for p in self._passes if not (p.covers(url, proxy) or p.covers(landed, proxy))]
            self._passes = old + new

    def pass_for(self, url: str, proxy: str | None) -> Pass | None:
        """Return the newest pass that counts for url, if any."""
        with self._lock:
            return next((p for p in reversed(self._passes) if p.covers(url, proxy)), None)

    def drop_pass(self, refused: Pass, *urls: str) -> None:
        """Forget a pass the site refused, with its cookies; a newer pass stays."""
        hosts = {host_of(url) for url in urls}
        with self._lock:
            if refused not in self._passes:
                return
            self._passes = [
                p
                for p in self._passes
                if p.earned > refused.earned or not any(p.covers(u, refused.proxy) for u in urls)
            ]
            for cookie in self.all_cookies(refused.proxy):
                theirs = any(domain_matches(h, cookie.domain) for h in hosts)
                if theirs and cookie.name.lower() in PASS_COOKIES:
                    self._cookies.pop(self._key(cookie, refused.proxy), None)

    def mark_browser_only(self, url: str, proxy: str | None) -> None:
        """Remember that only a browser gets through to this host for now."""
        with self._lock:
            until = time.monotonic() + _BROWSER_ONLY_SECONDS
            self._browser_only[(host_of(url), proxy)] = until

    def is_browser_only(self, url: str, proxy: str | None) -> bool:
        """True if fast HTTP was useless for this host a short while ago."""
        with self._lock:
            return self._browser_only.get((host_of(url), proxy), 0.0) > time.monotonic()
