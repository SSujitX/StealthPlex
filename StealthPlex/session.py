from __future__ import annotations

import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from StealthPlex.cookies import (
    cookie_matches,
    domain_matches,
    host_of,
    site_of,
    site_of_host,
)
from StealthPlex.identity import Cookie, Identity
from StealthPlex.passbook import Passbook

PASS_COOKIES = frozenset(
    {"cf_clearance", "datadome", "_abck", "reese84", "_px3", "aws-waf-token", "kp_uidz"}
)
# More cookies of bot checks, and how others of them start.
_CHECK_COOKIES = PASS_COOKIES | {
    "__cf_bm", "_cfuvid", "ak_bmsc", "bm_s", "bm_so", "bm_ss", "bm_sv", "bm_sz", "pxcts", "sec_cpt",
}
_CHECK_COOKIE_STARTS = ("_px", "cf_chl_", "incap_ses_", "kp_uidz", "nlbi_", "visid_incap_")
_BROWSER_ONLY_SECONDS = 1800.0


def is_check_cookie(name: str) -> bool:
    """True for a cookie that counts only for the address and the browser it was given to."""
    low = name.lower()
    return low in _CHECK_COOKIES or low.startswith(_CHECK_COOKIE_STARTS)


def cookies_for(
    cookies: tuple[Cookie, ...], identity: Identity | None, *, brave: bool
) -> tuple[Cookie, ...]:
    """Leave out the passes when the browser that starts is not the one that earned them."""
    if identity is None or identity.is_brave == brave:
        return cookies
    return tuple(c for c in cookies if not is_check_cookie(c.name))


# proxy and browser (both None for normal cookies), domain, path, name
_Key = tuple[str | None, tuple[str, ...] | None, str, str, str]


@dataclass(frozen=True, slots=True)
class Pass:
    """A passed check: the identity that earned it, where it counts and since when."""

    domain: str
    host_only: bool
    proxy: str | None
    identity: Identity
    engine: str | None = None
    earned: float = field(default_factory=time.monotonic)

    def covers(self, url: str, proxy: str | None) -> bool:
        """True if this pass counts for url when sent through proxy."""
        return self.proxy == proxy and self.covers_host(host_of(url))

    def covers_host(self, host: str) -> bool:
        """True if this pass counts for a host or cookie domain."""
        return domain_matches(host, self.domain, host_only=self.host_only)


class Session:
    """Cookies, earned passes and browser-only hosts of one client; thread safe."""

    def __init__(self, passbook: Passbook | None = None) -> None:
        """Start empty; a passbook keeps the passes for the next start of the program."""
        self._passbook = passbook
        self._looked_up: set[tuple[str, str | None]] = set()
        self._lock = threading.RLock()
        # Keeps the changes of the file in order; nobody waits for it just to read a pass.
        self._book_lock = threading.Lock()
        self._cookies: dict[_Key, Cookie] = {}
        self._passes: list[Pass] = []
        self._browser_only: dict[tuple[str, str | None], float] = {}
        self._gates: dict[tuple[str, str | None], threading.Lock] = {}

    def gate(self, url: str, proxy: str | None) -> threading.Lock:
        """Return the lock that lets one browser at a time pass the check of this site."""
        with self._lock:
            return self._gates.setdefault((site_of(url), proxy), threading.Lock())

    @staticmethod
    def _key(cookie: Cookie, proxy: str | None, identity: Identity | None) -> _Key:
        """Return where a cookie is kept; passes are kept apart per proxy and identity."""
        browser = identity.key if identity else None
        if not is_check_cookie(cookie.name):
            proxy = browser = None
        return (proxy, browser, cookie.domain, cookie.path, cookie.name)

    def store(
        self, cookies: Iterable[Cookie], proxy: str | None = None, identity: Identity | None = None
    ) -> None:
        """Save cookies under their own domain; an expired one deletes the saved one."""
        now = time.time()
        with self._lock:
            for cookie in cookies:
                key = self._key(cookie, proxy, identity)
                if cookie.expires is not None and cookie.expires <= now:
                    self._cookies.pop(key, None)
                else:
                    self._cookies[key] = cookie

    def all_cookies(
        self, proxy: str | None = None, identity: Identity | None = None
    ) -> tuple[Cookie, ...]:
        """Return every live cookie this identity may send, for engines that follow redirects."""
        now = time.time()
        with self._lock:
            return tuple(
                cookie
                for key, cookie in self._cookies.items()
                if key == self._key(cookie, proxy, identity)
                and (cookie.expires is None or cookie.expires > now)
            )

    def remember_pass(
        self,
        url: str,
        identity: Identity,
        proxy: str | None,
        landed: str | None = None,
        cookies: Iterable[Cookie] = (),
        engine: str | None = None,
    ) -> None:
        """Save who passed the check of url and its cookies, also where a redirect landed."""
        landed, cookies, today = landed or url, tuple(cookies), time.time()
        proof = [
            cookie
            for cookie in cookies
            if cookie.name.lower() in PASS_COOKIES
            and (cookie.expires is None or cookie.expires > today)
            and (cookie_matches(cookie, landed) or cookie_matches(cookie, url))
        ]
        # Saved ones come first, or they would seem to be newer than this one.
        self._look_up(url, proxy)
        self._look_up(landed, proxy)
        scopes = {(cookie.domain, cookie.host_only) for cookie in proof}
        for host in (host_of(landed), host_of(url)):
            if not any(domain_matches(host, d, host_only=only) for d, only in scopes):
                scopes.add((host, True))
        with self._book_lock:
            with self._lock:
                self.store(cookies, proxy, identity)
                now = time.monotonic()
                earned = [Pass(d, only, proxy, identity, engine, now) for d, only in scopes]
                others = [
                    p
                    for p in self._passes
                    if p.proxy != proxy or (p.domain, p.host_only) not in scopes
                ]
                self._passes = others + earned
            if self._passbook:
                for site in {site_of(url), site_of(landed)}:
                    theirs = [cookie for cookie in proof if site_of_host(cookie.domain) == site]
                    self._passbook.save(site, proxy, identity, engine, theirs)

    def pass_for(self, url: str, proxy: str | None) -> Pass | None:
        """Return the pass made for the smallest part of the site that holds url, if any."""
        self._look_up(url, proxy)
        with self._lock:
            found = [p for p in self._passes if p.covers(url, proxy)]
        return max(found, key=lambda p: (len(p.domain), p.host_only, p.earned), default=None)

    def _look_up(self, url: str, proxy: str | None) -> None:
        """Take over the pass of an earlier run, once for every site."""
        place = (site_of(url), proxy)
        if self._passbook is None or place in self._looked_up:
            return
        with self._lock:
            if place in self._looked_up:
                return
            now = time.monotonic()
            for saved in self._passbook.load(*place):
                self.store(saved.cookies, proxy, saved.identity)
                scopes = {(cookie.domain, cookie.host_only) for cookie in saved.cookies}
                # One time for all of them: a pass is refused as a whole.
                self._passes += [
                    Pass(domain, only, proxy, saved.identity, saved.engine, now)
                    for domain, only in scopes
                ]
            self._looked_up.add(place)

    def drop_pass(self, refused: Pass, *urls: str) -> None:
        """Forget a pass the site refused, with its cookies; newer and other ones stay."""
        with self._book_lock:
            gone = self._forget(refused, urls)
            if self._passbook:
                for site in {site_of_host(domain) for domain, _ in gone}:
                    self._passbook.drop(site, refused.proxy, gone)

    def _forget(self, refused: Pass, urls: tuple[str, ...]) -> set[tuple[str, bool]]:
        """Take a refused pass out of the memory and return the places it counted for."""
        with self._lock:
            if refused not in self._passes:
                return set()
            before = self._passes
            self._passes = [
                p
                for p in self._passes
                if p.earned > refused.earned
                or p.identity != refused.identity
                or not any(p.covers(u, refused.proxy) for u in urls)
            ]
            for key, cookie in list(self._cookies.items()):
                if key[:2] != (refused.proxy, refused.identity.key):
                    continue
                theirs = any(
                    domain_matches(host_of(u), cookie.domain, host_only=cookie.host_only)
                    for u in urls
                )
                kept = any(
                    p.proxy == refused.proxy
                    and p.identity == refused.identity
                    and p.covers_host(cookie.domain)
                    for p in self._passes
                )
                if theirs and not kept:
                    del self._cookies[key]
            return {(p.domain, p.host_only) for p in before if p not in self._passes}

    def mark_browser_only(self, url: str, proxy: str | None) -> None:
        """Remember that only a browser gets through to this host for now."""
        with self._lock:
            until = time.monotonic() + _BROWSER_ONLY_SECONDS
            self._browser_only[(host_of(url), proxy)] = until

    def is_browser_only(self, url: str, proxy: str | None) -> bool:
        """True if fast HTTP was useless for this host a short while ago."""
        with self._lock:
            return self._browser_only.get((host_of(url), proxy), 0.0) > time.monotonic()
