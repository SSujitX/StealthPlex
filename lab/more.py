"""What the last refused sites show, and DataDome's slider asked for on purpose."""
import json, os, random, re, sys, time
from contextlib import suppress
from urllib.parse import quote
import curl_cffi
from StealthPlex import browsers, provision
from StealthPlex.progress import Messages
from StealthPlex.engines.seleniumbase import worker

lane, zone = sys.argv[1], sys.argv[2]
os.environ["TZ"] = zone; time.tzset()
provision.ensure_browser(Messages(False)); os.makedirs("shots", exist_ok=True)
sys.argv = ["slider.py", "none"]
src = open("lab/slider.py", encoding="utf-8").read()
exec(src[:src.index("SITES = {")].replace('os.environ["TZ"] = "America/New_York"; time.tzset()', ""))
T0 = time.monotonic()
TEXT = "(document.body?document.body.innerText:'').slice(0,220).replace(/\\s+/g,' ')"

def start():
    return worker._start_browser(headless=False, headed=True, browser_args=["--disable-component-update", *MEMORY], no_tt=True, browser_executable_path=browsers.preferred_browser(headless=False))

def watch(name, url, seconds=16):
    sb = start(); t0 = time.monotonic(); last = None
    say = lambda *a: print(f"M|{name}|{zone}|{time.monotonic()-t0:5.1f}|", *a, flush=True)
    try:
        sb.get(url)
        while time.monotonic() - t0 < seconds:
            time.sleep(.4); now = None
            with suppress(Exception):
                html = sb.get_page_source()
                now = (sb.evaluate(worker._STATUS_JS), dd(html), len(html) // 30000, sb.get_title()[:40], (sb.evaluate(FRAME) or "")[:60])
            if now and now != last: say(now); last = now
            if now and now[0] == 200 and len(html) > 60000: say("PASS"); break
        with suppress(Exception): say("text", sb.evaluate(TEXT))
        with suppress(Exception): say("frame", sb.evaluate(FRAME)[:420])
        with suppress(Exception): sb.save_screenshot(f"shots/{name}-{zone.split('/')[-1]}.png")
    finally:
        with suppress(Exception): sb.driver.stop()

def forced():
    sites = ["https://www.g2.com/", "https://www.tripadvisor.com/", "https://www.reuters.com/", "https://www.etsy.com/", "https://www.pokemoncenter.com/", "https://www.leboncoin.fr/"]
    ways = [dict(impersonate="chrome110"), dict(impersonate="safari15_5"), dict(impersonate="chrome", headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/120.0"}), dict(headers={"User-Agent": "curl/8.5"})]
    done = 0
    for url in sites:
        for n, way in enumerate(ways):
            r = curl_cffi.get(url, timeout=10, **way); m = re.search(r"dd\s*=\s*(\{.*?\})", r.text, re.S)
            d = json.loads(m[1].replace("'", '"')) if m else {}
            print("F|", url, n, r.status_code, d.get("rt"), d.get("t"), flush=True)
            if d.get("rt") == "c" and d.get("t") == "fe" and done < 3:
                done += 1; slide(url, d, done); break
        if done == 3: break

def slide(url, d, n):
    sb = start(); t0 = time.monotonic(); say = lambda *a: print(f"F|slide{n}|{time.monotonic()-t0:5.1f}|", *a, flush=True)
    try:
        sb.get(f"https://geo.captcha-delivery.com/captcha/?initialCid={quote(d['cid'])}&hash={d['hsh']}&cid={quote(d['cookie'])}&t=fe&referer={quote(url, safe='')}&s={d['s']}&e={d['e']}&dm=cd")
        sb.evaluate("window.__m=[];window.addEventListener('message',e=>__m.push(String(e.data).slice(0,200)))")
        time.sleep(3); parts = json.loads(sb.evaluate(PARTS)); say(parts, sb.evaluate(TEXT)); sb.save_screenshot(f"shots/slide{n}-a.png")
        open(f"shots/slide{n}.html", "w").write(sb.get_page_source())
        for turn in (1, 2):
            s, g = parts[0], parts[1]
            drag(sb, s[1] + s[3] / 2, s[2] + s[4] / 2, g[1] + g[3] / 2 + (22.5 if turn == 1 else 0), 0); time.sleep(.3); sb.save_screenshot(f"shots/slide{n}-b{turn}.png")
            time.sleep(2.5); say("after", sb.evaluate("JSON.stringify(window.__m||null)"), sb.evaluate(TEXT)); sb.save_screenshot(f"shots/slide{n}-c{turn}.png")
            now = sb.evaluate(PARTS); parts = json.loads(now)
            if not parts[0]: break
    except Exception as e: say("failed", type(e).__name__, str(e)[:200])
    finally:
        with suppress(Exception): sb.driver.stop()

LANES = {"dd": [("etsy", "https://www.etsy.com/"), ("pokemon", "https://www.pokemoncenter.com/"), ("g2", "https://www.g2.com/")],
         "rest": [("ebay", "https://www.ebay.com/sch/i.html?_nkw=lamp"), ("stockx", "https://stockx.com/sneakers"), ("glassdoor", "https://www.glassdoor.com/Job/index.htm"), ("chewy", "https://www.chewy.com/"), ("realtor", "https://www.realtor.com/")]}
if lane == "forced": forced()
else:
    for name, url in LANES[lane]:
        try: watch(name, url)
        except Exception as e: print(f"M|{name}|ERR|{type(e).__name__} {str(e)[:200]}", flush=True)
