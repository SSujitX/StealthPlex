"""The browser that quick requests say they are: the Chrome most people have today."""

from __future__ import annotations

import sys

# Sites with Akamai refuse an old version. A daily workflow raises this number.
CHROME_VERSION = 159

# How Chromium mixes the three names it gives itself; both change with every version.
_ORDERS = ((0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0))
_FILLERS = " (:-./);=?_"
_FILLER_VERSIONS = ("8", "99", "24")
_MAC = ("macOS", "Macintosh; Intel Mac OS X 10_15_7")
_WINDOWS = ("Windows", "Windows NT 10.0; Win64; x64")
# What browsers send when a visitor types an address, besides their name.
_VISIT = {
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-User": "?1",
    "Sec-Fetch-Dest": "document",
    "Accept-Encoding": "gzip, deflate, br, zstd",
    "Priority": "u=0, i",
}
_CHROME_VISIT = {**_VISIT, "Accept-Language": "en-US,en;q=0.9"}
_FIREFOX_VISIT = {
    **_VISIT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.5",
    "TE": "trailers",
}
# The order of Chrome's headers, measured; "*" are those that only this request has.
_END = (
    "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-User", "Sec-Fetch-Dest", "Referer",
    "Accept-Encoding", "Accept-Language", "Cookie", "Priority",
)
_PAGE_ORDER = (
    "Host", "Connection", "Content-Length", "Cache-Control", "sec-ch-ua", "sec-ch-ua-mobile",
    "sec-ch-ua-platform", "Upgrade-Insecure-Requests", "*", "Content-Type", "User-Agent",
    "Origin", "Accept", *_END,
)
_API_ORDER = (
    "Host", "Connection", "Content-Length", "sec-ch-ua-platform", "*", "User-Agent", "sec-ch-ua",
    "Content-Type", "sec-ch-ua-mobile", "Accept", "Origin", *_END,
)
_FIREFOX_ORDER = (
    "Host", "User-Agent", "Accept", "Accept-Language", "Accept-Encoding", "Referer",
    "Content-Type", "Content-Length", "*", "Origin", "Connection", "Cookie",
    "Upgrade-Insecure-Requests", "Sec-Fetch-Dest", "Sec-Fetch-Mode", "Sec-Fetch-Site",
    "Sec-Fetch-User", "Priority", "TE",
)


def brands(version: int) -> str:
    """Return the client hint ``sec-ch-ua`` of this version of Chrome."""
    first, second = (_FILLERS[(version + step) % len(_FILLERS)] for step in (0, 1))
    filler = (f"Not{first}A{second}Brand", _FILLER_VERSIONS[version % len(_FILLER_VERSIONS)])
    names = (filler, ("Chromium", str(version)), ("Google Chrome", str(version)))
    mixed = [""] * 3
    for place, (name, number) in zip(_ORDERS[version % len(_ORDERS)], names, strict=True):
        mixed[place] = f'"{name}";v="{number}"'
    return ", ".join(mixed)


def page_accept(version: int) -> str:
    """Return what this version of Chrome accepts when it opens a page."""
    images = "image/jxl,image/avif" if version >= 156 else "image/avif"
    return (
        f"text/html,application/xhtml+xml,application/xml;q=0.9,{images},image/webp,image/apng,"
        "*/*;q=0.8,application/signed-exchange;v=b3;q=0.7"
    )


def as_chrome(headers: dict[str, str | None] | None) -> dict[str, str | None]:
    """Add the name of today's Chrome, unless the caller wants to be somebody else."""
    own = dict(headers or {})
    given = {name.lower() for name in own}
    if given & {"user-agent", "sec-ch-ua"}:
        return own
    system, computer = _WINDOWS if sys.platform == "win32" else _MAC
    added = {
        "sec-ch-ua": brands(CHROME_VERSION),
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": f'"{system}"',
        "User-Agent": (
            f"Mozilla/5.0 ({computer}) AppleWebKit/537.36 (KHTML, like Gecko) "
            f"Chrome/{CHROME_VERSION}.0.0.0 Safari/537.36"
        ),
        "Accept": page_accept(CHROME_VERSION),
    }
    return {name: value for name, value in added.items() if name.lower() not in given} | own


def header_order(headers: dict[str, str | None] | None, *, firefox: bool = False) -> list[str]:
    """Return all names in the order of the browser; Chrome has one for pages and one for APIs."""
    given = {name.lower(): (name, value) for name, value in (headers or {}).items()}
    is_api = given.get("sec-fetch-dest", ("", ""))[1] == "empty"
    order = _FIREFOX_ORDER if firefox else _API_ORDER if is_api else _PAGE_ORDER
    usual = {name.lower() for name in order}
    place = order.index("*")
    own = [name for low, (name, _value) in given.items() if low not in usual]
    return [*order[:place], *own, *order[place + 1 :]]


def whole_request(headers: dict[str, str | None], *, firefox: bool = False) -> dict[str, str]:
    """Return all that the browser sends, with these headers and without those that are None."""
    given = {name.lower() for name in headers}
    usual = _FIREFOX_VISIT if firefox else as_chrome(_CHROME_VISIT)
    added = {name: value for name, value in usual.items() if name.lower() not in given}
    return {name: value for name, value in (added | headers).items() if value is not None}
