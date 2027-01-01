"""Camoucat worker process; runs in Camoucat's own environment, without StealthPlex."""

from __future__ import annotations

import json
import random
import sys
import time
from contextlib import suppress
from typing import Any
from urllib.parse import unquote, urlsplit

RESULT_PREFIX = "STEALTHPLEX_RESULT "
# Starting the browser counts as time of the job.
_STARTED = time.monotonic()
_CHALLENGE = "_cf_chl_opt"
# Which document is open: its start time, or 0 while it still loads.
_DOCUMENT_JS = "document.readyState === 'loading' ? 0 : performance.timeOrigin"
_CHECKBOX_HOST = "challenges.cloudflare.com"


def _proxy_options(proxy: str) -> dict[str, str]:
    """Convert a proxy URL to the form Playwright takes."""
    parts = urlsplit(proxy if "://" in proxy else f"http://{proxy}")
    if not parts.hostname:
        raise ValueError("the proxy URL has no host name")
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    options = {"server": f"{parts.scheme}://{host}" + (f":{parts.port}" if parts.port else "")}
    if parts.username is not None:
        options["username"] = unquote(parts.username)
    if parts.password is not None:
        options["password"] = unquote(parts.password)
    return options


def _click_checkbox(page: Any) -> None:
    """Click the Turnstile checkbox when the challenge shows one."""
    for frame in page.frames:
        if _CHECKBOX_HOST not in frame.url:
            continue
        box = frame.frame_element().bounding_box()
        if box and box["width"] > 0 and box["height"] > 0:
            x = box["x"] + random.uniform(24, 32)
            y = box["y"] + box["height"] / 2 + random.uniform(-4, 4)
            page.mouse.click(x, y, delay=random.randint(60, 160))
            return


def _wait_for_page(page: Any, deadline: float, solve: bool) -> str:
    """Return the page source once the challenge is gone or time is up."""
    next_click = time.monotonic() + 2.0
    source = ""
    while True:
        with suppress(Exception):
            page.wait_for_load_state("domcontentloaded", timeout=2000)
            opened = page.evaluate(_DOCUMENT_JS)
            source = page.content()
            # A passed check loads the next page, maybe just while its source is read.
            if opened and _CHALLENGE not in source and page.evaluate(_DOCUMENT_JS) == opened:
                return source
        if time.monotonic() >= deadline:
            return source
        if solve and time.monotonic() >= next_click:
            with suppress(Exception):
                _click_checkbox(page)
            next_click = time.monotonic() + 4.0
        page.wait_for_timeout(400)


def _run(job: dict[str, Any]) -> dict[str, Any]:
    """Open one page in Camoucat and return what the site answered."""
    from camoucat.pkgman import camoucat_path
    from camoucat.sync_api import Camoucat

    camoucat_path(download_if_missing=False)
    headless = job.get("headless")
    options: dict[str, Any] = {
        "headless": True if headless is None else headless,
        "humanize": True,
        "telemetry": False,
    }
    if job.get("proxy"):
        options["proxy"] = _proxy_options(job["proxy"])
    with Camoucat(**options) as browser:
        page = browser.new_page()
        if job.get("cookies"):
            page.context.add_cookies(job["cookies"])
        documents: list[Any] = []

        def keep(response: Any) -> None:
            """Remember the answers that loaded a page in the main frame."""
            with suppress(Exception):
                if response.request.is_navigation_request() and response.frame == page.main_frame:
                    documents.append(response)

        page.on("response", keep)
        deadline = _STARTED + float(job["timeout"])
        left = max(1.0, deadline - time.monotonic())
        page.goto(job["url"], timeout=left * 1000, wait_until="domcontentloaded")
        html = _wait_for_page(page, deadline, bool(job.get("solve", True)))
        headers: dict[str, str] = {}
        if documents:
            headers = dict(documents[-1].headers)
            with suppress(Exception):
                headers = dict(documents[-1].all_headers())
        return {
            "ok": True,
            "status": documents[-1].status if documents else 0,
            "url": page.url,
            "headers": headers,
            "html": html,
            "cookies": page.context.cookies(),
            "user_agent": page.evaluate("navigator.userAgent"),
        }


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
