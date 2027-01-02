"""What DataDome and Kasada answer a browser, with and without a fast request before it."""
import json, re, sys, time
from contextlib import suppress
from StealthPlex import browsers, provision
from StealthPlex.engines.registry import create_engine
from StealthPlex.progress import Messages

provision.ensure_browser(Messages(True))
SEEN = "JSON.stringify(performance.getEntriesByType('resource').map(e => [e.name.split('?')[0].slice(-60), e.responseStatus, Math.round(e.transferSize)]).slice(0, 14))"

def dd(text):
    m = re.search(r"dd\s*=\s*(\{.*?\})", text, re.S)
    return " ".join(re.findall(r"'(?:rt|t|s)'\s*:\s*[^,}]+", m[1])) if m else ""

def fast(url):
    p = create_engine("curl_cffi").request("GET", url, timeout=30)
    print(f"FAST|{url}|{p.status_code}|{len(p.text)}|{dd(p.text)}", flush=True)

def slow(url, seconds=14):
    from StealthPlex.engines.seleniumbase import worker
    with browsers.open_window(None) as w:
        options = {"browser_args": list(w.args), "no_tt": True}
        if w.brave: options["browser_executable_path"] = w.brave
        sb = worker._start_browser(headless=False, headed=True, **options)
        try:
            if "first" not in done:
                done.add("first")
                print("BROWSER|", sb.evaluate("navigator.userAgent + ' | ' + navigator.platform"), flush=True)
            sb.get(url); t0 = time.monotonic()
            for at in (0.5, 3, 7, seconds):
                time.sleep(max(0, at - (time.monotonic() - t0)))
                with suppress(Exception):
                    html = sb.get_page_source()
                    status = sb.evaluate(worker._STATUS_JS)
                    names = [c.name for c in sb.get_all_cookies()]
                    print(f"SLOW|{url}|{at}|{status}|{len(html)}|{dd(html)}|{names[:12]}|{sb.evaluate(SEEN)}", flush=True)
                    frame = re.search(r'captcha-delivery\.com/(captcha|interstitial)/[^"]*', html)
                    if frame: print("FRAME|", re.sub(r"(cid|hash|initialCid|e|b)=[^&]*&?", "", frame[0])[:200], flush=True)
                    if len(html) > 60000: break
        finally:
            with suppress(Exception): sb.driver.stop()

done = set()
for url, order in (("https://www.etsy.com/", "sf"), ("https://www.g2.com/", "fs"), ("https://www.tripadvisor.com/", "sf"), ("https://www.hyatt.com/", "s"), ("https://www.realtor.com/", "s")):
    for step in order:
        try: (slow if step == "s" else fast)(url)
        except Exception as e: print(f"ERR|{url}|{step}|{e!r}"[:300], flush=True)
