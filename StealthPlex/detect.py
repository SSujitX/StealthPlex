"""Decide whether a response is a block page, and which kind."""

from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import TYPE_CHECKING

from StealthPlex.blocks import Block, BlockKind
from StealthPlex.types import BROWSER_ENGINES

if TYPE_CHECKING:
    from StealthPlex.response import Response

_BODY_LIMIT = 200_000
# Block pages sent with a success status are tiny; a longer page only mentions them.
_SMALL_PAGE = 15_000

_CF_CODE_KINDS: dict[str, BlockKind] = {
    "1005": "ip_ban",
    "1006": "ip_ban",
    "1007": "ip_ban",
    "1008": "ip_ban",
    "1009": "ip_ban",
    "1106": "ip_ban",
    "1015": "rate_limit",
    "1010": "denied",
    "1020": "denied",
}
_CF_CODES = "|".join(sorted(_CF_CODE_KINDS, key=len, reverse=True))
_CF_ERROR_RE = re.compile(
    r"\berror(?:\s*code|_code)?[\"']?\s*[:=#-]?\s*[\"']?(" + _CF_CODES + r")\b"
)
_CF_CLASS_CODE_RE = re.compile(r"cf-error-code[^>]*>\s*(" + _CF_CODES + r")\b")
_CF_JSON_CODE_RE = re.compile(
    r'["\']error_code["\']\s*:\s*["\']?(' + _CF_CODES + r")\b"
)
_CF_INTERACTIVE_RE = re.compile(
    r'["\']?ctype["\']?\s*[:=]\s*["\']?interactive\b'
)
_CF_PAGE_MARKERS = (
    "cf-error-details",
    "cf-error-code",
    "used cloudflare to restrict access",
    "attention required! | cloudflare",
    "attention required | cloudflare",
    "cloudflare_error",
)
# The whole body of Cloudflare's short error, also as a browser shows plain text.
_CF_SHORT_ERROR_RE = re.compile(r"error(?:[ _]code)?:?\s*\d{4}")
_HIDDEN_RE = re.compile(r"<(head|title|style|script|noscript)\b.*?</\1\s*>", re.DOTALL)
_TAG_RE = re.compile(r"<[^>]*>")
_HUMAN_CHECK_TITLES = ("denied", "human", "robot", "verif")
# Cloudflare sends its 10xx error pages with these; 530 is handled on its own.
_CF_ERROR_STATUS = (403, 429)
_TITLE_RE = re.compile(r"<title\b[^>]*>(.*?)</title>", re.DOTALL)
_DD_VAR_RE = re.compile(r"\bvar\s+dd\s*=")
_AKAMAI_REF_RE = re.compile(
    r"\breference\b\s*:?\s*(?:&#32;\s*)?(?:#|&#35;)\s*[0-9a-f]+(?:\.|&#46;)[0-9a-f]+"
)
_AKAMAI_CHECK_RE = re.compile(r"""<\w+[^>]*\bid=["']sec-if-cpt-container["']""")
_IMPERVA_FRAME_RE = re.compile(r"<iframe[^>]*_incapsula_resource([^>]*)")
_KASADA_SCRIPT_RE = re.compile(r"<script[^>]*/ips\.js\b")
_GOOGLE_RE = re.compile(r"https?://(?:[\w-]+\.)*google(?:\.[a-z]{2,3}){1,2}/(sorry/|search\b)")
# The link for those whose browser did not run Google's script; a page of results has none.
_GOOGLE_RETRY = "emsg=SG_REL"

# What scripts get instead of data: (vendor, kind, texts that are all in the small JSON).
_JSON_CHECKS: tuple[tuple[str, BlockKind, tuple[str, ...]], ...] = (
    ("datadome", "captcha", ('"url"', "captcha-delivery.com/")),
    ("akamai", "challenge", ('"sec-cp-challenge"', "true")),
    ("akamai", "challenge", ('"cpr_chlge"', "true")),
    ("perimeterx", "captcha", ('"appid"', '"px', '"blockscript"')),
)

# Checks that a browser passes by itself: (vendor, pattern of a tag that only they have).
_SELF_CHECKS = tuple(
    (vendor, re.compile(pattern, re.DOTALL))
    for vendor, pattern in (
        ("anubis", r"<script[^>]*(?:[\"']anubis_challenge[\"']|/anubis/static/js/main\.)"),
        ("ddos_guard", r"<script[^>]*[\"']/\.well-known/ddos-guard/"),
        ("f5", r"<script[^>]*[\"']/tspd/.*please enable javascript to view the page"),
        ("fastly", r"<link[^>]*[\"']/_fs-ch-.*<title>client challenge<"),
        ("ozon", r"<title>antibot challenge page<"),
        ("qrator", r"<script[^>]*[\"']/__qrator/qauth"),
        ("sucuri", r"<script[^>]*>[^<]*sucuri_cloudproxy_js\s*="),
        ("vercel", r"<title>vercel security checkpoint<"),
        ("wildberries", r"<script[^>]*[\"']/__wbaas/challenges/"),
    )
)

# (vendor, kind, texts of which one is enough)
_SUBSTRING_RULES: tuple[tuple[str, BlockKind, tuple[str, ...]], ...] = (
    ("imperva", "denied", ("incapsula incident id",)),
    ("perimeterx", "captcha", ("#px-captcha", 'id="px-captcha"', "id='px-captcha'")),
)


def detect_block(response: Response) -> Block | None:
    """Return the block behind a response, or None when it looks like content."""
    headers = _lower_headers(response.headers)
    status = response.status_code
    retry_after = _parse_retry_after(headers.get("retry-after"))
    form = _content_form(headers.get("content-type", ""))

    if headers.get("cf-mitigated", "").strip().lower() == "challenge":
        return Block("cloudflare", "challenge", retry_after=retry_after)
    aws = _aws_header_block(headers, status, retry_after)
    if aws is not None:
        return aws
    kasada = _kasada_header_block(headers, status, retry_after)
    if kasada is not None:
        return kasada

    if 520 <= status <= 526:
        return None
    google = _google_block(response, retry_after)
    if google is not None:
        return google

    scan = form in ("html", "text", "missing")
    fast = bool(headers) and response.engine not in BROWSER_ENGINES
    if status < 400 and not scan:
        return None
    raw = _body_prefix(response) if scan or form == "json" else ""
    low = raw.lower()

    if form == "json" and status in _CF_ERROR_STATUS and "cloudflare_error" in low:
        code = _cf_json_error_code(low)
        if code is not None:
            return _cf_code_block(code, retry_after)

    if status >= 400 and len(raw) <= _SMALL_PAGE and raw.lstrip().startswith("{"):
        for vendor, kind, parts in _JSON_CHECKS:
            if all(part in low for part in parts):
                return Block(vendor, kind, retry_after=retry_after)

    if status == 530:
        if scan:
            code = _cf_error_code(low)
            if code is not None:
                return _cf_code_block(code, retry_after)
        return None

    if status < 400 and fast:
        # Some checks come with a success status, most of them as a tiny page.
        small = len(raw) <= _SMALL_PAGE
        frame = _imperva_frame(low, retry_after) if small else None
        return frame or _script_check(low, status, retry_after)
    if scan and (status >= 400 or len(raw) <= _SMALL_PAGE):
        block = _cloudflare_body_block(low, status, headers, retry_after)
        if block is None:
            block = _vendor_body_block(low, status, retry_after)
        if block is not None:
            return block
    elif scan and _is_open_challenge(low):
        return _challenge_block(low, retry_after)
    elif scan and (check := _script_check(low, status, retry_after)):
        return check
    elif scan and _is_open_captcha(low):
        return _vendor_body_block(low, status, retry_after)

    if status == 429:
        return Block("unknown", "rate_limit", retry_after=retry_after)
    if status == 403:
        return _forbidden_block(response, form, raw, retry_after)
    return None


def _lower_headers(headers: dict[str, str]) -> dict[str, str]:
    """Normalize header names for case-insensitive lookups."""
    return {str(name).lower(): str(value) for name, value in headers.items()}


def _content_form(content_type: str) -> str:
    """Classify the content type as html, text, json, missing or other."""
    media = content_type.split(";", 1)[0].strip().lower()
    if not media:
        return "missing"
    if "html" in media:
        return "html"
    if media.startswith("text/"):
        return "text"
    if media == "application/json" or media.endswith("+json"):
        return "json"
    return "other"


def _body_prefix(response: Response) -> str:
    """Return at most the first 200 KB of the body as text."""
    text = response.text
    if text:
        return text[:_BODY_LIMIT]
    return response.content[:_BODY_LIMIT].decode("utf-8", errors="replace")


def _parse_retry_after(value: str | None) -> float | None:
    """Parse Retry-After as seconds or an HTTP date, clamped at zero."""
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        try:
            when = parsedate_to_datetime(raw)
        except (TypeError, ValueError, OverflowError):
            return None
        if when is None:
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        seconds = (when - datetime.now(timezone.utc)).total_seconds()
    if not math.isfinite(seconds):
        return None
    return max(0.0, seconds)


def _aws_header_block(
    headers: dict[str, str], status: int, retry_after: float | None
) -> Block | None:
    """Detect an AWS WAF challenge or captcha response."""
    action = headers.get("x-amzn-waf-action")
    if action is None or status not in (202, 405):
        return None
    kind: BlockKind = "captcha" if "captcha" in action.lower() else "challenge"
    return Block("aws_waf", kind, retry_after=retry_after)


def _kasada_header_block(
    headers: dict[str, str], status: int, retry_after: float | None
) -> Block | None:
    """Detect a Kasada challenge response from its x-kpsdk headers."""
    if status not in (403, 429):
        return None
    if not any(name.startswith("x-kpsdk-") for name in headers):
        return None
    return Block("kasada", "challenge", retry_after=retry_after)


def _google_block(response: Response, retry_after: float | None) -> Block | None:
    """Detect Google's captcha, and the page it sends instead of results to run its script."""
    place = _GOOGLE_RE.match(response.url.lower())
    if place is None:
        return None
    if place.group(1) == "sorry/":
        return Block("google", "captcha", retry_after=retry_after)
    script_only = "/httpservice/retry/enablejs" in response.text and _GOOGLE_RETRY in response.text
    if script_only and "<h3" not in response.text:
        return Block("google", "challenge", retry_after=retry_after)
    return None


def _cf_code_block(code: str, retry_after: float | None) -> Block:
    """Build the Cloudflare block for a known 10xx error code."""
    return Block("cloudflare", _CF_CODE_KINDS[code], code=code, retry_after=retry_after)


def _cf_error_code(low: str) -> str | None:
    """Extract a supported Cloudflare 10xx code from the lowered body."""
    match = _CF_ERROR_RE.search(low) or _CF_CLASS_CODE_RE.search(low)
    return match.group(1) if match is not None else None


def _cf_json_error_code(low: str) -> str | None:
    """Extract a supported Cloudflare code from a JSON error_code field."""
    match = _CF_JSON_CODE_RE.search(low)
    return match.group(1) if match is not None else None


def _challenge_block(low: str, retry_after: float | None) -> Block:
    """Build the block for a Cloudflare challenge page; "interactive" needs a click."""
    kind: BlockKind = "captcha" if _CF_INTERACTIVE_RE.search(low) else "challenge"
    return Block("cloudflare", kind, retry_after=retry_after)


def _is_open_challenge(low: str) -> bool:
    """True for a challenge a browser shows; an article only names its parts."""
    return "_cf_chl_opt" in low and "/cdn-cgi/challenge-platform/h/" in low


def _asks_for_a_human(low: str) -> bool:
    """True if the title is the one of a check."""
    title = _title_text(low) or ""
    return any(word in title for word in _HUMAN_CHECK_TITLES)


def _is_open_captcha(low: str) -> bool:
    """True for a DataDome or PerimeterX check that grew large in a browser."""
    if "geo.captcha-delivery.com" in low and _DD_VAR_RE.search(low):
        return True
    return "px-captcha" in low and _asks_for_a_human(low)


def _cloudflare_body_block(
    low: str,
    status: int,
    headers: dict[str, str],
    retry_after: float | None,
) -> Block | None:
    """Detect Cloudflare challenge and error pages in the lowered body."""
    if _is_open_challenge(low) or (status >= 400 and "_cf_chl_opt" in low):
        return _challenge_block(low, retry_after)
    if not _from_cloudflare(headers, low):
        return None
    if _cf_code_allowed(low, status, headers):
        code = _cf_error_code(low)
        if code is not None:
            return _cf_code_block(code, retry_after)
    named = status >= 400 or any(marker in low for marker in _CF_PAGE_MARKERS)
    if named and "sorry, you have been blocked" in low:
        return Block("cloudflare", "denied", retry_after=retry_after)
    if status >= 400:
        title = _title_text(low)
        if title is not None and "attention required" in title:
            return Block("cloudflare", "denied", retry_after=retry_after)
        if "used cloudflare to restrict access" in low:
            return Block("cloudflare", "denied", retry_after=retry_after)
    return None


def _from_cloudflare(headers: dict[str, str], low: str) -> bool:
    """True when Cloudflare sent the page; browsers give no headers, so they count."""
    if not headers or "cf-ray" in headers or "cloudflare" in headers.get("server", "").lower():
        return True
    return any(marker in low for marker in _CF_PAGE_MARKERS)


def _visible_text(low: str) -> str:
    """Return what a visitor reads on a small page."""
    return _TAG_RE.sub(" ", _HIDDEN_RE.sub(" ", low)).strip()


def _cf_code_allowed(low: str, status: int, headers: dict[str, str]) -> bool:
    """True when the page is Cloudflare's own error, not a page that mentions a number."""
    if any(marker in low for marker in _CF_PAGE_MARKERS):
        return True
    if headers and status not in _CF_ERROR_STATUS:
        return False
    return len(low) <= 2000 and bool(_CF_SHORT_ERROR_RE.fullmatch(_visible_text(low)))


def _script_check(low: str, status: int, retry_after: float | None) -> Block | None:
    """Detect the pages of AWS, Akamai, Imperva and Kasada that only run their script."""
    # AWS offers the same parts for the site's own forms, on pages of any size.
    alone = status >= 400 or len(low) <= _SMALL_PAGE
    if alone and "awswafintegration" in low and "challenge-container" in low:
        return Block("aws_waf", "challenge", retry_after=retry_after)
    if alone and "awswafcaptcha" in low and "captcha-container" in low:
        return Block("aws_waf", "captcha", retry_after=retry_after)
    container = "sec-if-cpt-container" in low and _AKAMAI_CHECK_RE.search(low)
    if container or "/_sec/verify?provider=interstitial" in low:
        return Block("akamai", "challenge", retry_after=retry_after)
    if "pardon our interruption" in (_title_text(low) or ""):
        return Block("imperva", "challenge", retry_after=retry_after)
    if "kpsdk" in low and _KASADA_SCRIPT_RE.search(low):
        if status >= 400 or not _visible_text(low):
            return Block("kasada", "challenge", retry_after=retry_after)
    if alone:
        for vendor, pattern in _SELF_CHECKS:
            if pattern.search(low):
                return Block(vendor, "challenge", retry_after=retry_after)
    return None


def _imperva_frame(low: str, retry_after: float | None) -> Block | None:
    """Detect Imperva's check in a frame; its "Error 15" there is a refusal, not a check."""
    frame = _IMPERVA_FRAME_RE.search(low)
    if frame is None:
        return None
    kind: BlockKind = "denied" if "edet=15" in frame.group(1) else "challenge"
    return Block("imperva", kind, retry_after=retry_after)


def _vendor_body_block(low: str, status: int, retry_after: float | None) -> Block | None:
    """Detect non-Cloudflare bot vendors in the lowered body."""
    check = _script_check(low, status, retry_after)
    if check is not None:
        return check
    if "geo.captcha-delivery.com" in low and _DD_VAR_RE.search(low):
        return Block("datadome", "captcha", retry_after=retry_after)
    # Imperva puts its script on normal pages too; its check is a frame or nothing but the script.
    if frame := _imperva_frame(low, retry_after):
        return frame
    if status == 403 and "_incapsula_resource" in low and not _visible_text(low):
        return Block("imperva", "challenge", retry_after=retry_after)
    for vendor, kind, needles in _SUBSTRING_RULES:
        if not any(needle in low for needle in needles):
            continue
        # A page about PerimeterX names its parts too.
        if vendor != "perimeterx" or status >= 400 or _asks_for_a_human(low):
            return Block(vendor, kind, retry_after=retry_after)
    if "_pxappid" in low:
        title = _title_text(low)
        if title is not None and "denied" in title:
            return Block("perimeterx", "denied", retry_after=retry_after)
    if "access denied" in low and (
        "errors.edgesuite.net" in low or _AKAMAI_REF_RE.search(low)
    ):
        return Block("akamai", "denied", retry_after=retry_after)
    return None


def _title_text(low: str) -> str | None:
    """Return the lowered title text, if the body has a title element."""
    match = _TITLE_RE.search(low)
    return match.group(1) if match is not None else None


def _looks_like_json(raw: str) -> bool:
    """True when the body starts like JSON and parses as JSON."""
    stripped = raw.lstrip()
    if not stripped or stripped[0] not in "{[":
        return False
    try:
        json.loads(stripped)
    except (ValueError, TypeError):
        return False
    return True


def _forbidden_block(
    response: Response,
    form: str,
    raw: str,
    retry_after: float | None,
) -> Block | None:
    """Return unknown denied for a 403 HTML or empty body, None for JSON."""
    if form in ("html", "text", "missing", "json"):
        empty = not raw.strip()
    else:
        empty = not response.text.strip()
    if empty:
        return Block("unknown", "denied", retry_after=retry_after)
    if form == "json":
        return None
    if form in ("html", "text", "missing"):
        if _looks_like_json(raw):
            return None
        return Block("unknown", "denied", retry_after=retry_after)
    return None
