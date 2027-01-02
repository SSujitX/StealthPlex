"""What a page does by itself after it refused the browser; every new document is saved."""
import os, sys, time
from contextlib import suppress
from StealthPlex import browsers, clock, provision
from StealthPlex.progress import Messages
from StealthPlex.engines.seleniumbase import worker
provision.ensure_browser(Messages(False)); os.makedirs("shots", exist_ok=True)
os.environ["TZ"] = clock.browser_zone() or ""; time.tzset()
detect = worker._load_detection()
from types import SimpleNamespace
for arg in sys.argv[1:]:
    name, url = arg.split("=", 1); T = time.monotonic(); last = None; n = 0
    with browsers.open_window(False) as w:
        sb = worker._start_browser(headless=False, headed=True, browser_args=[*w.args], no_tt=True, browser_executable_path=w.brave)
        try:
            worker._prepare(sb); sb.get(url)
            while time.monotonic() - T < 20:
                with suppress(Exception):
                    o = sb.evaluate(worker._DOCUMENT_JS); html = sb.get_page_source(); st = sb.evaluate(worker._STATUS_JS)
                    now = (o, st, len(html) // 4000)
                    if o and now != last:
                        b = detect(SimpleNamespace(status_code=int(st or 0), headers={}, engine="seleniumbase", text=html, content=b"", url=url))
                        last = now; n += 1; print(f"D|{name}|{time.monotonic()-T:5.1f}|{now} {b} {sb.get_title()[:50]!r}", flush=True)
                        if len(html) < 250000: open(f"shots/{name}-{n}.html", "w").write(html)
                        if st == 200 and len(html) > 100000: break
                time.sleep(.2)
            with suppress(Exception): sb.save_screenshot(f"shots/{name}.png")
        finally: sb.driver.stop()
