"""SeleniumBase worker process; runs Chrome or Brave over CDP in an isolated subprocess."""

from __future__ import annotations

import json
import os
import random
import re
import sys
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

RESULT_PREFIX = "STEALTHPLEX_RESULT "
# Starting the browser counts as time of the job.
_STARTED = time.monotonic()
# An open Cloudflare check has both; a page that explains it hardly ever does.
_CHALLENGE = ("_cf_chl_opt", "/cdn-cgi/challenge-platform/")
# Checks of other companies load the real page by themselves once they are satisfied.
_OTHER_CHECKS_TIME = 12.0
# A refusal nobody knows may be a check too: most of those open the page within two seconds.
_UNKNOWN_TIME = 3.0
# DataDome says with it that the address is banned: no browser has ever passed then.
_BANNED_RE = re.compile(r"""['"]t['"]\s*:\s*['"]bv['"]""", re.IGNORECASE)
# A site may have checks of two companies, one after the other.
_MOST_CHECKS = 3
# After the button of the mouse is released the page loads within three seconds.
_AFTER_HAND = 5.0
_BUTTON_JS = (
    "(() => { const box = document.querySelector('#px-captcha');"
    " if (!box || !box.querySelector('iframe')) return '';"
    " box.scrollIntoView({block: 'center'}); const r = box.getBoundingClientRect();"
    " return r.height < 40 ? '' : JSON.stringify([r.x, r.y, r.width, r.height]); })()"
)
# DataDome shows its slider in a frame of its own site.
_SLIDER_FRAME = "captcha-delivery.com/captcha/"
_FRAME_JS = (
    f"(() => {{ const frame = document.querySelector('iframe[src*=\"{_SLIDER_FRAME}\"]');"
    " if (!frame) return ''; const r = frame.getBoundingClientRect();"
    " return JSON.stringify([r.x, r.y]); })()"
)
_SLIDER_JS = (
    "(() => { const parts = ['.slider', '.sliderTarget'].map((n) => document.querySelector(n));"
    " if (parts.some((part) => !part || !part.offsetWidth)) return '';"
    " parts[0].scrollIntoView({block: 'center'});"
    " return JSON.stringify(parts.map((part) => { const r = part.getBoundingClientRect();"
    " return [r.x + r.width / 2, r.y + r.height / 2]; })); })()"
)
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


def _prepare(sb: Any) -> None:
    """Stop the browser from saving files, and let pages see the window in front."""
    from mycdp import browser, emulation

    wishes = browser.set_download_behavior("deny"), emulation.set_focus_emulation_enabled(True)
    for wish in wishes:
        with suppress(Exception):
            sb.loop.run_until_complete(sb.page.send(wish))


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


def _load_detection() -> Callable[[Any], Any]:
    """Load how StealthPlex recognises checks, without the rest of it: that would take time."""
    package = ModuleType("StealthPlex")
    package.__path__ = [str(Path(__file__).resolve().parents[2])]
    sys.modules.setdefault("StealthPlex", package)
    from StealthPlex.detect import detect_block

    return detect_block


def _other_check(sb: Any, source: str) -> str | None:
    """Return whose check is open, if it may pass by itself or with a hand on the mouse."""
    page = SimpleNamespace(
        status_code=int(sb.evaluate(_STATUS_JS) or 0), headers={}, engine="seleniumbase",
        text=source, content=b"", url=str(sb.evaluate("document.URL")),
    )
    block = _load_detection()(page)
    if block is not None and block.vendor == "unknown" and "<script" in source:
        return block.vendor
    if block is None or block.next_step != "browser":
        return None
    if block.vendor == "datadome" and _BANNED_RE.search(source):
        return None
    return block.vendor


def _mouse(sb: Any, kind: str, x: float, y: float, *, down: bool = False) -> None:
    """Send one event of the mouse to the page; the mouse of the computer stays where it is."""
    from mycdp import input_

    moved = kind == "mouseMoved"
    # A real mouse knows no half points, and reports this force while its button is down.
    event = input_.dispatch_mouse_event(
        kind, x=round(x), y=round(y), buttons=int(down), click_count=int(not moved),
        button=None if moved and not down else input_.MouseButton.LEFT,
        force=0.5 if down else None,
    )
    sb.loop.run_until_complete(sb.page.send(event))


def _press(sb: Any, x: float, y: float) -> None:
    """Move the mouse to a point like a hand does, and press its button."""
    start_x, start_y, steps = random.uniform(40, 300), random.uniform(40, 200), 18
    for step in range(1, steps + 1):
        part = step / steps
        part *= part * (3 - 2 * part)
        shake = random.uniform(-1.5, 1.5) if step < steps else 0.0
        over, under = start_x + (x - start_x) * part, start_y + (y - start_y) * part + shake
        _mouse(sb, "mouseMoved", over, under)
        time.sleep(random.uniform(0.008, 0.025))
    time.sleep(random.uniform(0.1, 0.2))
    _mouse(sb, "mousePressed", x, y, down=True)


def _hold_button(sb: Any, seconds: float) -> bool:
    """Hold PerimeterX's button down with a hand that is never quite still."""
    found = sb.evaluate(_BUTTON_JS)
    if not found:
        return False
    left, top, width, height = json.loads(found)
    # The button is at the left or in the middle of its box.
    x, y = left + width * random.uniform(0.3, 0.45), top + height * random.uniform(0.4, 0.6)
    _press(sb, x, y)
    try:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            time.sleep(random.uniform(0.1, 0.3))
            near_x, near_y = x + random.uniform(-0.6, 0.6), y + random.uniform(-0.6, 0.6)
            _mouse(sb, "mouseMoved", near_x, near_y, down=True)
    finally:
        _mouse(sb, "mouseReleased", x, y)
    return True


def _ask_frame(sb: Any, address: str, script: str) -> Any:
    """Run a script inside a frame of another site, which has a connection of its own."""
    from mycdp import runtime

    run = sb.loop.run_until_complete
    run(sb.driver.update_targets())
    # Frames that are gone stay in this list, before the new ones.
    for frame in reversed(sb.driver.targets):
        if frame.target.type_ == "iframe" and address in frame.target.url:
            frame.websocket_url = frame.websocket_url.replace("/iframe/", "/page/")
            with suppress(Exception):
                answer, _error = run(frame.send(runtime.evaluate(script, return_by_value=True)))
                if answer is not None and answer.value:
                    return answer.value
    return None


def _move_slider(sb: Any, seconds: float) -> bool:
    """Draw DataDome's slider to its end, first fast and then slower, like a hand."""
    place = sb.evaluate(_FRAME_JS)
    found = place and _ask_frame(sb, _SLIDER_FRAME, _SLIDER_JS)
    if not found:
        return False
    (left, top), ((x, y), (end, _)) = json.loads(place), json.loads(found)
    x, y = left + x + random.uniform(-9, 9), top + y + random.uniform(-6, 6)
    # The slider stops at its end; a hand goes a little further.
    way, sink, steps = left + end - x + random.uniform(16, 26), random.uniform(1, 5), 38
    _press(sb, x, y)
    try:
        time.sleep(random.uniform(0.08, 0.15))
        for step in range(1, steps + 1):
            part = 1 - (1 - step / steps) ** 2.2
            down_by = sink * part + random.uniform(-0.8, 0.8)
            _mouse(sb, "mouseMoved", x + way * part, y + down_by, down=True)
            time.sleep(seconds / steps * random.uniform(0.6, 1.4))
        time.sleep(random.uniform(0.12, 0.3))
    finally:
        _mouse(sb, "mouseReleased", x + way, y + sink)
    return True


# What a visitor does with the mouse for the check of a company: one entry for each try.
_BY_HAND: dict[str, tuple[tuple[Callable[[Any, float], bool], float], ...]] = {
    "perimeterx": ((_hold_button, 4.0), (_hold_button, 9.0)),
    "datadome": ((_move_slider, 0.8), (_move_slider, 1.4)),
}


def _wait_for_page(sb: Any, deadline: float, solve: bool) -> str:
    """Return the page source once the challenge is gone or time is up."""
    next_click = next_hand = time.monotonic() + 2.0
    others_end, checks = deadline, set[float]()
    by_hand, source = {vendor: list(tries) for vendor, tries in _BY_HAND.items()}, ""
    while True:
        with suppress(Exception):
            opened = sb.evaluate(_DOCUMENT_JS)
            source = sb.get_page_source() or source
            # A passed check loads the next page, maybe just while its source is read.
            whole = isinstance(opened, (int, float)) and opened > 0
            if whole and not _is_challenge(source) and sb.evaluate(_DOCUMENT_JS) == opened:
                vendor = _other_check(sb, source)
                if vendor is None:
                    return source
                if opened not in checks and len(checks) < _MOST_CHECKS:
                    checks.add(opened)
                    known = vendor != "unknown"
                    others_end = time.monotonic() + (_OTHER_CHECKS_TIME if known else _UNKNOWN_TIME)
                if time.monotonic() >= others_end:
                    return source
                tries = by_hand.get(vendor) if solve else None
                if tries and next_hand <= time.monotonic() < deadline - tries[0][1]:
                    use_hand, seconds = tries[0]
                    if use_hand(sb, seconds):
                        del tries[0]
                        others_end = next_hand = time.monotonic() + _AFTER_HAND
                        others_end += 3.0 if tries else 0.0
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
        _prepare(sb)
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
