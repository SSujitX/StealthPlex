"""Everything a site can read from the browser the library opens."""
import json, os, sys, time
from StealthPlex import browsers, clock
from StealthPlex.engines.seleniumbase import worker
if sys.platform != "win32": os.environ["TZ"] = clock.browser_zone() or ""
js = open(os.path.join(os.path.dirname(__file__), "fp.js"), encoding="utf-8").read().replace("\n", "")
with browsers.open_window(False, chrome_first=len(sys.argv) > 1) as w:
    brave = None if len(sys.argv) > 1 else browsers.find_brave()
    sb = worker._start_browser(headless=False, headed=True, browser_args=["--disable-component-update", *w.args], no_tt=True, **({"browser_executable_path": brave} if brave else {}))
    try:
        sb.get("https://example.com/"); time.sleep(.5); sb.evaluate(js)
        for _ in range(40):
            time.sleep(.2); t = sb.evaluate("window.__fp")
            if t: break
        for k, v in json.loads(t).items(): print("P|", k, "|", json.dumps(v))
    finally: sb.driver.stop()
