from __future__ import annotations

import time
from collections.abc import Iterable
from datetime import timezone
from email.utils import parsedate_to_datetime
from http.cookiejar import Cookie as JarCookie
from http.cookiejar import CookieJar
from ipaddress import ip_address
from typing import Any
from urllib.parse import urlsplit

from StealthPlex.identity import Cookie

_SHARED_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "gov", "net", "org"})


def host_of(url: str) -> str:
    """Return the lowercase host name of a URL."""
    return (urlsplit(url).hostname or "").lower()


def _is_ip(host: str) -> bool:
    """True if host is an IPv4 or IPv6 address."""
    try:
        ip_address(host)
    except ValueError:
        return False
    return True


def _is_shared_suffix(domain: str) -> bool:
    """True for domains many owners share, such as ``com`` or ``co.uk``."""
    labels = domain.split(".")
    if len(labels) == 1:
        return True
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in _SHARED_SECOND_LEVEL


def site_of(url: str) -> str:
    """Return the part of a URL's host name that belongs to one owner, such as example.com."""
    return site_of_host(host_of(url))


def site_of_host(host: str) -> str:
    """Return the part of a host name that belongs to one owner."""
    if _is_ip(host):
        return host
    labels = host.split(".")
    return ".".join(labels[-3 if _is_shared_suffix(".".join(labels[-2:])) else -2 :])


def domain_matches(host: str, domain: str, *, host_only: bool = False) -> bool:
    """True if a cookie for domain may be sent to host."""
    host, domain = host.lower(), domain.lower().lstrip(".")
    if host == domain:
        return True
    return not host_only and not _is_ip(host) and host.endswith("." + domain)


def cookies_of_answer(received: Iterable[Cookie], url: str) -> dict[str, str]:
    """Return the cookies a site has set, without those it deleted or other sites set."""
    found: dict[str, str] = {}
    now, host = time.time(), host_of(url)
    for cookie in received:
        if not domain_matches(host, cookie.domain, host_only=cookie.host_only):
            continue
        if cookie.expires is not None and cookie.expires <= now:
            found.pop(cookie.name, None)
        else:
            found[cookie.name] = cookie.value
    return found


def cookie_matches(cookie: Cookie, url: str) -> bool:
    """True if the cookie belongs in a request to url."""
    parts = urlsplit(url)
    path = parts.path or "/"
    prefix = cookie.path.rstrip("/")
    if cookie.secure and parts.scheme != "https" and host_of(url) not in ("localhost", "127.0.0.1"):
        return False
    if not (path == cookie.path or path.startswith(prefix + "/") or not prefix):
        return False
    return domain_matches(host_of(url), cookie.domain, host_only=cookie.host_only)


def _expiry(attributes: dict[str, str]) -> float | None:
    """Return the expiry time of a Set-Cookie line, Max-Age before Expires."""
    if "max-age" in attributes:
        try:
            return time.time() + int(attributes["max-age"])
        except ValueError:
            pass
    if "expires" in attributes:
        try:
            moment = parsedate_to_datetime(attributes["expires"])
        except (TypeError, ValueError):
            return None
        return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()
    return None


def parse_set_cookie(line: str, url: str) -> Cookie | None:
    """Parse one Set-Cookie line; None when the site may not set it for that domain."""
    first, *rest = line.split(";")
    name, separator, value = first.partition("=")
    if not separator or not name.strip():
        return None
    attributes: dict[str, str] = {}
    for part in rest:
        key, _, text = part.partition("=")
        attributes[key.strip().lower()] = text.strip()
    host = host_of(url)
    domain = attributes.get("domain", "").lower().lstrip(".")
    if domain and domain != host:
        if not domain_matches(host, domain) or _is_shared_suffix(domain):
            return None
    path = attributes.get("path", "")
    if not path.startswith("/"):
        path = urlsplit(url).path.rpartition("/")[0] or "/"
    return Cookie(
        name=name.strip(),
        value=value.strip(),
        domain=domain or host,
        path=path,
        secure="secure" in attributes,
        expires=_expiry(attributes),
        host_only=not domain,
    )


def parse_set_cookies(lines: Iterable[str], url: str) -> list[Cookie]:
    """Parse all Set-Cookie lines one response at url has sent."""
    return [cookie for line in lines if (cookie := parse_set_cookie(line, url))]


def cookies_from_browser(raw: Iterable[Any]) -> tuple[Cookie, ...]:
    """Convert cookies from Playwright, Selenium or CDP, as dicts or objects."""
    found: list[Cookie] = []
    for item in raw or ():
        get = item.get if isinstance(item, dict) else lambda key, obj=item: getattr(obj, key, None)
        name, domain = get("name"), str(get("domain") or "")
        if not name or not domain:
            continue
        expires = get("expires") or get("expiry")
        found.append(
            Cookie(
                name=str(name),
                value=str(get("value") or ""),
                domain=domain.lower().lstrip("."),
                path=str(get("path") or "/"),
                secure=bool(get("secure")),
                expires=float(expires) if expires and float(expires) > 0 else None,
                host_only=not domain.startswith("."),
            )
        )
    return tuple(found)


def request_cookies(url: str, cookies: dict[str, str] | None) -> list[Cookie]:
    """Scope cookies given for one request to the host of that request."""
    host = host_of(url)
    return [Cookie(str(k), str(v), host, host_only=True) for k, v in (cookies or {}).items()]


def browser_cookies(
    url: str, cookies: dict[str, str] | None, known: tuple[Cookie, ...]
) -> list[dict[str, Any]]:
    """Convert cookies to the form browsers take, each on its own domain."""
    found: list[dict[str, Any]] = []
    for cookie in (*known, *request_cookies(url, cookies)):
        record: dict[str, Any] = {
            "name": cookie.name,
            "value": cookie.value,
            "domain": cookie.domain if cookie.host_only else f".{cookie.domain}",
            "path": cookie.path,
            "secure": cookie.secure,
        }
        if cookie.expires:
            record["expires"] = cookie.expires
        found.append(record)
    return found


def cookie_jar(
    url: str, cookies: dict[str, str] | None, cookie_list: tuple[Cookie, ...]
) -> CookieJar:
    """Build a jar that keeps every cookie on its own domain, also after redirects."""
    jar = CookieJar()
    for item in (*cookie_list, *request_cookies(url, cookies)):
        domain = item.domain if item.host_only else f".{item.domain}"
        jar.set_cookie(
            JarCookie(
                version=0, name=item.name, value=item.value, port=None, port_specified=False,
                domain=domain, domain_specified=not item.host_only,
                domain_initial_dot=not item.host_only, path=item.path, path_specified=True,
                secure=item.secure, expires=None, discard=True, comment=None,
                comment_url=None, rest={},
            )
        )
    return jar
