"""SeleniumBase worker process; runs Chrome or Brave over CDP in an isolated subprocess."""

from __future__ import annotations

import json
import os
import random
import re
import sys
import time
from contextlib import suppress
from typing import Any

RESULT_PREFIX = "STEALTHPLEX_RESULT "
# Starting the browser counts as time of the job.
_STARTED = time.monotonic()
# An open Cloudflare check has both; a page that explains it hardly ever does.
_CHALLENGE = ("_cf_chl_opt", "/cdn-cgi/challenge-platform/")
# Checks of other companies; their scripts load the real page once they are satisfied.
_OTHER_CHECKS = (
    "awswafcookiedomainlist",
    "captcha-delivery.com",
    "_incapsula_resource",
    "sec-if-cpt-container",
    "/_sec/verify?provider=interstitial",
    "<title>pardon our interruption",
    "/ips.js",
    "kpsdk",
    "px-captcha",
)
_OTHER_CHECKS_TIME = 12.0
# DataDome says with it that the address is banned: no browser has ever passed then.
_BANNED_RE = re.compile(r"""['"]t['"]\s*:\s*['"]bv['"]""")
# A page that holds one of these is a check, whatever its status is.
_SURE_CHECKS = (
    "sec-if-cpt-container",
    "/_sec/verify?provider=interstitial",
    "<title>pardon our interruption",
)
# A site may have checks of two companies, one after the other.
_MOST_CHECKS = 3
# PerimeterX wants its button held down: how long, try by try.
_HOLD_SECONDS = (4.0, 9.0)
# After the button is released the page loads within three seconds.
_AFTER_HOLD = 5.0
_BUTTON_JS = (
    "(() => { const box = document.querySelector('#px-captcha');"
    " if (!box || !box.querySelector('iframe')) return '';"
    " box.scrollIntoView({block: 'center'}); const r = box.getBoundingClientRect();"
    " return r.height < 40 ? '' : JSON.stringify([r.x, r.y, r.width, r.height]); })()"
)
_HIDDEN_RE = re.compile(r"<(head|title|style|script|noscript)\b.*?</\1\s*>", re.DOTALL)
_TAG_RE = re.compile(r"<[^>]*>")
_SMALL_PAGE = 15_000
_LOOK_AGAIN = 0.15
_START_TRIES = 4
_BRANDS_JS = "JSON.stringify(navigator.userAgentData || null)"
_STATUS_JS = (
    "(performance.getEntriesByType('navigation')[0] || {}).responseStatus || 0"
)
# Which document is open: its start time, or 0 while it still loads.
_DOCUMENT_JS = "document.readyState === 'loading' ? 0 : performance.timeOrigin"


def _start_browser(**options: Any) -> Any:
    """Open the browser in direct CDP mode."""
    from seleniumbase import sb_cdp
    from seleniumbase.undetected.cdp_driver.browser import get_registered_instances

    for tries_left in reversed(range(_START_TRIES)):
        try:
            return sb_cdp.Chrome("about:blank", **options)
        except (IndexError, StopIteration, RuntimeError):
            # A browser that runs for the first time may not have its page yet.
            if not tries_left:
                raise
            for browser in list(get_registered_instances()):
                with suppress(Exception):
                    browser.stop()
            time.sleep(1.5)
    return None


def _refuse_downloads(sb: Any) -> None:
    """Stop the browser from saving files."""
    from mycdp import browser

    with suppress(Exception):
        sb.loop.run_until_complete(sb.page.send(browser.set_download_behavior("deny")))


def _set_cookies(sb: Any, cookies: list[dict[str, Any]]) -> None:
    """Give the browser the cookies that belong to the page, with their scope."""
    from mycdp import network

    if not cookies:
        return
    fields = ("name", "value", "domain", "path", "secure")
    params = [network.CookieParam(**{key: cookie[key] for key in fields}) for cookie in cookies]
    sb.loop.run_until_complete(sb.page.send(network.set_cookies(params)))


def _is_challenge(source: str) -> bool:
    """True while Cloudflare's check is open."""
    return all(part in source for part in _CHALLENGE)


def _is_other_check(sb: Any, source: str) -> bool:
    """True while the page is a check of another company, not a page that names one."""
    low = source[:200_000].lower()
    if not any(part in low for part in _OTHER_CHECKS):
        return False
    if "captcha-delivery.com" in low and _BANNED_RE.search(low):
        return False
    status = int(sb.evaluate(_STATUS_JS) or 0)
    if status == 202 or status >= 400 or any(part in low for part in _SURE_CHECKS):
        return True
    # Normal pages carry such scripts too, but a check shows no text of its own.
    return len(source) <= _SMALL_PAGE and not _TAG_RE.sub("", _HIDDEN_RE.sub("", low)).strip()


def _hold_button(sb: Any, seconds: float) -> bool:
    """Hold PerimeterX's button down with a hand that is never quite still."""
    from mycdp import input_

    found = sb.evaluate(_BUTTON_JS)
    if not found:
        return False

    def mouse(kind: str, x: float, y: float, *, down: bool = False) -> None:
        """Send one event of the mouse to the page."""
        moved = kind == "mouseMoved"
        event = input_.dispatch_mouse_event(
            kind, x=x, y=y, buttons=int(down), click_count=int(not moved),
            button=None if moved and not down else input_.MouseButton.LEFT,
        )
        sb.loop.run_until_complete(sb.page.send(event))

    left, top, width, height = json.loads(found)
    # The button is at the left or in the middle of its box.
    x, y = left + width * random.uniform(0.3, 0.45), top + height * random.uniform(0.4, 0.6)
    start_x, start_y, steps = random.uniform(40, 300), random.uniform(40, 200), 18
    for step in range(1, steps + 1):
        part = step / steps
        part *= part * (3 - 2 * part)
        shake = random.uniform(-1.5, 1.5) if step < steps else 0.0
        mouse("mouseMoved", start_x + (x - start_x) * part, start_y + (y - start_y) * part + shake)
        time.sleep(random.uniform(0.008, 0.025))
    time.sleep(random.uniform(0.1, 0.2))
    mouse("mousePressed", x, y, down=True)
    try:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            time.sleep(random.uniform(0.1, 0.3))
            mouse(
                "mouseMoved", x + random.uniform(-0.6, 0.6), y + random.uniform(-0.6, 0.6),
                down=True,
            )
    finally:
        mouse("mouseReleased", x, y)
    return True


def _wait_for_page(sb: Any, deadline: float, solve: bool) -> str:
    """Return the page source once the challenge is gone or time is up."""
    next_click = next_hold = time.monotonic() + 2.0
    others_end, checks = deadline, set[float]()
    holds, source = list(_HOLD_SECONDS), ""
    while True:
        with suppress(Exception):
            opened = sb.evaluate(_DOCUMENT_JS)
            source = sb.get_page_source() or source
            # A passed check loads the next page, maybe just while its source is read.
            whole = isinstance(opened, (int, float)) and opened > 0
            if whole and not _is_challenge(source) and sb.evaluate(_DOCUMENT_JS) == opened:
                if not _is_other_check(sb, source):
                    return source
                if opened not in checks and len(checks) < _MOST_CHECKS:
                    checks.add(opened)
                    others_end = time.monotonic() + _OTHER_CHECKS_TIME
                if time.monotonic() >= others_end:
                    return source
                hold = solve and holds and "px-captcha" in source
                if hold and next_hold <= time.monotonic() < deadline - holds[0]:
                    if _hold_button(sb, holds[0]):
                        del holds[0]
                        others_end = next_hold = time.monotonic() + _AFTER_HOLD
                        others_end += 3.0 if holds else 0.0
        if time.monotonic() >= deadline:
            return source
        if solve and _is_challenge(source) and time.monotonic() >= next_click:
            with suppress(Exception):
                sb.solve_captcha()
            next_click = time.monotonic() + 4.0
        time.sleep(_LOOK_AGAIN)


def _client_hints(sb: Any) -> dict[str, str]:
    """Read the client hints the browser sends with its requests."""
    with suppress(Exception):
        found = json.loads(sb.evaluate(_BRANDS_JS)) or {}
        brands = ", ".join(f'"{b["brand"]}";v="{b["version"]}"' for b in found["brands"])
        return {
            "sec-ch-ua": brands,
            "sec-ch-ua-mobile": "?1" if found["mobile"] else "?0",
            "sec-ch-ua-platform": f'"{found["platform"]}"',
        }
    return {}


def _result(sb: Any, html: str, target: str) -> dict[str, Any]:
    """Describe the open page as JSON-safe values."""
    if str(sb.evaluate("document.URL")).startswith("chrome-error:"):
        raise RuntimeError("the browser could not load the page")
    status = 0
    with suppress(Exception):
        status = int(sb.evaluate(_STATUS_JS))
    fields = ("name", "value", "domain", "path", "secure", "expires")
    return {
        "ok": True,
        "status": status,
        "url": str(sb.get_current_url() or target),
        "html": html,
        "cookies": [{f: getattr(c, f, None) for f in fields} for c in sb.get_all_cookies()],
        "user_agent": str(sb.get_user_agent()),
        "client_hints": _client_hints(sb),
    }


def _run(job: dict[str, Any]) -> dict[str, Any]:
    """Open one page and return what the site answered."""
    options = dict(job.get("options") or {})
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        options["sandbox"] = False
    headless = bool(job["headless"])
    sb = _start_browser(headless=headless, headed=not headless, **options)
    try:
        _refuse_downloads(sb)
        _set_cookies(sb, list(job.get("cookies") or ()))
        sb.get(job["url"])
        deadline = _STARTED + float(job["timeout"])
        html = _wait_for_page(sb, deadline, bool(job.get("solve", True)))
        return _result(sb, html, str(job["url"]))
    finally:
        with suppress(Exception):
            sb.driver.stop()


def main() -> int:
    """Read one JSON job from stdin and write one result line to stdout."""
    output, sys.stdout = sys.stdout, sys.stderr
    try:
        result = _run(json.loads(sys.stdin.buffer.read()))
    except Exception as exc:
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    output.write(f"\n{RESULT_PREFIX}{json.dumps(result)}\n")
    output.flush()
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
