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
