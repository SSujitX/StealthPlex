"""Brave with and without its Shields against DataDome, Kasada and Cloudflare."""
import re, sys, time
from contextlib import suppress
from StealthPlex import browsers, provision
from StealthPlex.progress import Messages
from StealthPlex.engines.seleniumbase import worker
from seleniumbase.undetected.cdp_driver import config

provision.ensure_browser(Messages(True))
original = config.get_default_preferences
def without_shields(**kw):
    prefs = original(**kw)
    down = {p: {"setting": 2} for p in ("*,*", "http://*,*", "https://*,*")}
    prefs.setdefault("profile", {}).setdefault("content_settings", {}).setdefault("exceptions", {})["braveShields"] = down
    return prefs
LOOK = "JSON.stringify([[...navigator.plugins].map(p=>p.name).slice(0,3), navigator.hardwareConcurrency, navigator.deviceMemory, (()=>{try{const g=document.createElement('canvas').getContext('webgl');const e=g.getExtension('WEBGL_debug_renderer_info');return g.getParameter(e.UNMASKED_RENDERER_WEBGL)}catch(e){return 'x'}})()])"
def dd(text):
    m = re.search(r"dd\s*=\s*(\{.*?\})", text, re.S)
    return " ".join(re.findall(r"'(?:rt|t)'\s*:\s*[^,}]+", m[1])) if m else ""
def visit(label, url, seconds):
    config.get_default_preferences = without_shields if "off" in label else original
    with browsers.open_window(None) as w:
        brave = None if "chrome" in label else w.brave
        options = {"browser_args": list(w.args), "no_tt": True}
        if brave: options["browser_executable_path"] = brave
        sb = worker._start_browser(headless=False, headed=True, **options)
        try:
            sb.get(url); t0 = time.monotonic(); html = ""; status = 0
            while time.monotonic() - t0 < seconds:
                with suppress(Exception):
                    html = sb.get_page_source(); status = sb.evaluate(worker._STATUS_JS)
                if "cloudflare" in url or "nopecha" in url:
                    if "_cf_chl_opt" in html and time.monotonic() - t0 > 2: 
                        with suppress(Exception): sb.solve_captcha()
                        time.sleep(1.5)
                    elif status == 200 and html and "_cf_chl_opt" not in html: break
                elif status == 200 and len(html) > 30000: break
                time.sleep(0.3)
            look = ""
            with suppress(Exception): look = sb.evaluate(LOOK)
            ok = status == 200 and "_cf_chl_opt" not in html and not dd(html)
            print(f"V|{label}|{url}|{'PASS' if ok else 'no'}|{status}|{len(html)}|{time.monotonic()-t0:.1f}s|{dd(html)}|{look}", flush=True)
        finally:
            with suppress(Exception): sb.driver.stop()
SITES = ["https://www.tripadvisor.com/", "https://www.realtor.com/", "https://www.g2.com/", "https://www.hyatt.com/", "https://nopecha.com/demo/cloudflare"]
for label in ("off", "on", "off again", "chrome"):
    for url in SITES:
        try: visit(label, url, 14 if "nopecha" in url else 8)
        except Exception as e: print(f"V|{label}|{url}|ERR|{e!r}"[:300], flush=True)
