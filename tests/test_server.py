"""Live check on public Cloudflare test pages; made for a server, also runs on a PC.

Run: uv run tests/test_server.py [smart|seleniumbase|scrapling|camoucat|curl_cffi|wreq]
"""

from __future__ import annotations

import logging
import os
import sys
import time

from StealthPlex import Fetch
from StealthPlex.engines.registry import installed_engine_ids
from StealthPlex.exceptions import StealthPlexError

PAGES = {
    "challenge": ("https://www.scrapingcourse.com/cloudflare-challenge", "bypassed"),
    "antibot": ("https://www.scrapingcourse.com/antibot-challenge", "bypassed"),
    "nopecha": ("https://nopecha.com/demo/cloudflare", "nopecha"),
}


def check(fetch: object, page: str) -> tuple[bool, str]:
    """Fetch one page; return whether its real content arrived, and a table row."""
    url, proof = PAGES[page]
    started = time.perf_counter()
    try:
        response = fetch.get(url)
    except StealthPlexError as exc:
        seconds = time.perf_counter() - started
        reason = " ".join(str(exc).split())[-300:].replace("|", "/")
        return False, f"| {page} | FAIL | {seconds:.1f} s | - | {reason} |"
    seconds = time.perf_counter() - started
    passed = not response.blocked and proof in response.text.lower()
    note = str(response.block or "") or f"{len(response.content)} bytes"
    route = " > ".join(response.attempts)
    result = "pass" if passed else "FAIL"
    answer = f"{response.status_code} {note}"
    return passed, f"| {page} | {result} | {seconds:.1f} s | {route} | {answer} |"


def main() -> int:
    """Check every page twice; succeed when more than half of the requests got through."""
    logging.basicConfig(level=logging.WARNING)
    logging.getLogger("StealthPlex").setLevel(logging.DEBUG)
    name = sys.argv[1] if len(sys.argv) > 1 else "smart"
    print("installed:", ", ".join(installed_engine_ids()))
    fetch = Fetch() if name == "smart" else Fetch(fallback=[name])
    rows, passed = [], 0
    for page in PAGES:
        for _ in range(2):
            good, row = check(fetch, page)
            passed += good
            rows.append(row)
            print(row, flush=True)
    total = len(rows)
    lines = [
        f"### {name}: {passed} of {total}",
        "| page | result | time | route | answer |",
        "|---|---|---|---|---|",
        *rows,
        "",
    ]
    print("\n" + "\n".join(lines))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as file:
            file.write("\n".join(lines) + "\n")
    return 0 if passed * 2 > total else 1


if __name__ == "__main__":
    sys.exit(main())
