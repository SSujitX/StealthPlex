"""The time zone a browser shows; one that does not fit its address looks like a server."""

from __future__ import annotations

import logging
import re
import sys
import threading
import time
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from StealthPlex.processes import STOP

log = logging.getLogger("StealthPlex")

# Both say where the address that asks is: with its time zone, or only the country.
_WHERE_URLS = (
    "https://workers.cloudflare.com/cf.json",
    "https://www.cloudflare.com/cdn-cgi/trace",
)
_ZONE_RE = re.compile(r'"timezone"\s*:\s*"([A-Za-z]+(?:/[A-Za-z_-]+)+)"')
_COUNTRY_RE = re.compile(r"(?m)^loc=([A-Z]{2})\s*$")
_WHERE_SECONDS = 4.0
# A rotating proxy brings a new address, and a new entry, with every request.
_MOST_KNOWN = 200
# The address behind a proxy may change.
_ASK_AGAIN = 600.0
_UTC_NAMES = frozenset({"UTC", "Etc/UTC", "UCT", "Universal", "Zulu", "Coordinated Universal Time"})
# Where most people of a country live, or most of its servers stand.
_ZONES = dict(
    entry.split()
    for entry in """
    AE Asia/Dubai|AL Europe/Tirane|AM Asia/Yerevan|AR America/Argentina/Buenos_Aires
    AT Europe/Vienna|AU Australia/Sydney|AZ Asia/Baku|BA Europe/Sarajevo|BD Asia/Dhaka
    BE Europe/Brussels|BG Europe/Sofia|BH Asia/Bahrain|BO America/La_Paz|BR America/Sao_Paulo
    BY Europe/Minsk|CA America/Toronto|CH Europe/Zurich|CL America/Santiago|CN Asia/Shanghai
    CO America/Bogota|CR America/Costa_Rica|CY Asia/Nicosia|CZ Europe/Prague|DE Europe/Berlin
    DK Europe/Copenhagen|DO America/Santo_Domingo|DZ Africa/Algiers|EC America/Guayaquil
    EE Europe/Tallinn|EG Africa/Cairo|ES Europe/Madrid|FI Europe/Helsinki|FR Europe/Paris
    GB Europe/London|GE Asia/Tbilisi|GH Africa/Accra|GR Europe/Athens|GT America/Guatemala
    HK Asia/Hong_Kong|HN America/Tegucigalpa|HR Europe/Zagreb|HU Europe/Budapest|ID Asia/Jakarta
    IE Europe/Dublin|IL Asia/Jerusalem|IN Asia/Kolkata|IQ Asia/Baghdad|IR Asia/Tehran
    IS Atlantic/Reykjavik|IT Europe/Rome|JM America/Jamaica|JO Asia/Amman|JP Asia/Tokyo
    KE Africa/Nairobi|KG Asia/Bishkek|KH Asia/Phnom_Penh|KR Asia/Seoul|KW Asia/Kuwait
    KZ Asia/Almaty|LB Asia/Beirut|LK Asia/Colombo|LT Europe/Vilnius|LU Europe/Luxembourg
    LV Europe/Riga|LY Africa/Tripoli|MA Africa/Casablanca|MD Europe/Chisinau|ME Europe/Podgorica
    MK Europe/Skopje|MM Asia/Yangon|MN Asia/Ulaanbaatar|MT Europe/Malta|MX America/Mexico_City
    MY Asia/Kuala_Lumpur|NG Africa/Lagos|NL Europe/Amsterdam|NO Europe/Oslo|NP Asia/Kathmandu
    NZ Pacific/Auckland|OM Asia/Muscat|PA America/Panama|PE America/Lima|PH Asia/Manila
    PK Asia/Karachi|PL Europe/Warsaw|PR America/Puerto_Rico|PT Europe/Lisbon|PY America/Asuncion
    QA Asia/Qatar|RO Europe/Bucharest|RS Europe/Belgrade|RU Europe/Moscow|SA Asia/Riyadh
    SE Europe/Stockholm|SG Asia/Singapore|SI Europe/Ljubljana|SK Europe/Bratislava
    SN Africa/Dakar|SV America/El_Salvador|TH Asia/Bangkok|TN Africa/Tunis|TR Europe/Istanbul
    TW Asia/Taipei|TZ Africa/Dar_es_Salaam|UA Europe/Kyiv|UG Africa/Kampala|US America/New_York
    UY America/Montevideo|UZ Asia/Tashkent|VE America/Caracas|VN Asia/Ho_Chi_Minh
    ZA Africa/Johannesburg
    """.replace("\n", "|").split("|")
    if entry.strip()
)

_known: dict[str | None, tuple[float, str | None]] = {}


def browser_zone(proxy: str | None = None, seconds: float = 60.0) -> str | None:
    """Return the time zone for a browser, or None when the computer's own one fits.

    A computer that is set to UTC is taken for a server. With a proxy the zone has to fit the
    address of the proxy. Windows gives its browsers no choice.
    """
    if sys.platform == "win32":
        return None
    is_server = time.tzname[0] in _UTC_NAMES
    if not proxy and not is_server:
        return None
    zone = _zone_of_address(proxy, min(seconds / 4, 2 * _WHERE_SECONDS))
    if is_server:
        return zone or _ZONES["US"]
    return zone if zone and not _is_same_time(zone) else None


def _is_same_time(zone: str) -> bool:
    """True if the clocks of this computer and of the zone show the same now."""
    now = time.time()
    try:
        there = datetime.fromtimestamp(now, ZoneInfo(zone)).utcoffset()
    except (LookupError, OSError, ValueError):
        return False
    return there is not None and there.total_seconds() == time.localtime(now).tm_gmtoff


def _zone_of_address(proxy: str | None, seconds: float) -> str | None:
    """Return the time zone of the address that sites see; None when nobody answers in time."""
    until, zone = _known.get(proxy, (0.0, None))
    if until > time.monotonic():
        return zone
    found: list[str | None] = []
    # A thread of its own: the caller may run out of time, or be cancelled.
    asking = threading.Thread(target=lambda: found.append(_find_zone(proxy)), daemon=True)
    asking.start()
    stop, end = STOP.get(), time.monotonic() + seconds
    while asking.is_alive() and time.monotonic() < end and not (stop and stop.is_set()):
        asking.join(0.05)
    return found[0] if found else None


def _find_zone(proxy: str | None) -> str | None:
    """Ask for the time zone of the address, and keep the answer for a while."""
    zone = None
    for url in _WHERE_URLS:
        try:
            answer = _ask(url, proxy)
        except Exception as exc:
            # Its text may hold the login of the proxy.
            log.debug("the time zone of this address is unknown: %s", type(exc).__name__)
            continue
        if found := _ZONE_RE.search(answer):
            zone = found.group(1)
        elif found := _COUNTRY_RE.search(answer):
            zone = _ZONES.get(found.group(1))
        if zone:
            break
    if len(_known) >= _MOST_KNOWN:
        _known.clear()
    _known[proxy] = (time.monotonic() + _ASK_AGAIN, zone)
    return zone


def _ask(url: str, proxy: str | None) -> str:
    """Ask Cloudflare where this address is."""
    from curl_cffi import requests

    options: dict[str, Any] = {"proxy": proxy} if proxy else {}
    return requests.get(url, impersonate="chrome", timeout=_WHERE_SECONDS, **options).text
