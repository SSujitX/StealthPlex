"""The time zone a browser shows; one that does not fit its address looks like a server."""

from __future__ import annotations

import logging
import re
import sys
import time
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

log = logging.getLogger("StealthPlex")

# Answers with the country of the address that asks, in plain text.
_WHERE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
_WHERE_SECONDS = 5.0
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

_countries: dict[str | None, tuple[float, str | None]] = {}


def browser_zone(proxy: str | None = None) -> str | None:
    """Return the time zone for a browser, or None when the computer's own one fits.

    A computer that is set to UTC is taken for a server. With a proxy the zone has to fit the
    address of the proxy. Windows gives its browsers no choice.
    """
    if sys.platform == "win32":
        return None
    is_server = time.tzname[0] in _UTC_NAMES
    if not proxy and not is_server:
        return None
    zone = _ZONES.get(_country(proxy) or "")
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


def _country(proxy: str | None) -> str | None:
    """Return the country of the address that sites see; None when nobody answers."""
    until, country = _countries.get(proxy, (0.0, None))
    if until > time.monotonic():
        return country
    country = None
    try:
        if found := re.search(r"(?m)^loc=([A-Z]{2})\s*$", _ask(proxy)):
            country = found.group(1)
    except Exception as exc:
        # Its text may hold the login of the proxy.
        log.debug("the country of this address is unknown: %s", type(exc).__name__)
    _countries[proxy] = (time.monotonic() + _ASK_AGAIN, country)
    return country


def _ask(proxy: str | None) -> str:
    """Ask Cloudflare where this address is."""
    from curl_cffi import requests

    options: dict[str, Any] = {"proxy": proxy} if proxy else {}
    return requests.get(_WHERE_URL, impersonate="chrome", timeout=_WHERE_SECONDS, **options).text
