"""DataDome's slider: the browser's own mouse events, or a virtual screen with a real mouse."""
import json, os, random, re, sys, time
from contextlib import suppress
from StealthPlex import browsers, provision
from StealthPlex.progress import Messages
from StealthPlex.engines.seleniumbase import worker
from mycdp import input_

provision.ensure_browser(Messages(False))
os.environ["TZ"] = "America/New_York"; time.tzset()
os.makedirs("shots", exist_ok=True)
MEMORY = browsers._IN_MEMORY_ARGS
FRAME = "(()=>{const f=document.querySelector('iframe[src*=\"captcha-delivery.com/\"]'); if(!f) return ''; const r=f.getBoundingClientRect(); return JSON.stringify([f.src,r.x,r.y,r.width,r.height])})()"
PARTS = "JSON.stringify(['.slider','.sliderTarget','.sliderContainer','canvas'].map(s=>{const e=document.querySelector(s); if(!e) return null; const r=e.getBoundingClientRect(); return [s,r.x,r.y,r.width,r.height]}))"

def dd(text):
    m = re.search(r"dd\s*=\s*(\{.*?\})", text, re.S)
    return " ".join(re.findall(r"'(?:rt|t)'\s*:\s*[^,}]+", m[1])) if m else ""

def drag(sb, x1, y1, x2, y2):
    def mouse(kind, x, y, down=False):
        moved = kind == "mouseMoved"
        sb.loop.run_until_complete(sb.page.send(input_.dispatch_mouse_event(kind, x=x, y=y, buttons=int(down), click_count=int(not moved), button=None if moved and not down else input_.MouseButton.LEFT)))
    sx, sy = random.uniform(100, 400), random.uniform(50, 200)
    for n in range(1, 25):
        f = n / 24; f = f * f * (3 - 2 * f); mouse("mouseMoved", sx + (x1 - sx) * f, sy + (y1 - sy) * f + random.uniform(-1, 1)); time.sleep(random.uniform(.008, .02))
    time.sleep(.15); mouse("mousePressed", x1, y1, True); time.sleep(random.uniform(.08, .15))
    steps = 38
    for n in range(1, steps + 1):
        f = n / steps; f = 1 - (1 - f) ** 2.2
        mouse("mouseMoved", x1 + (x2 - x1) * f, y1 + 3 * f + random.uniform(-.8, .8), True); time.sleep(random.uniform(.012, .028))
    time.sleep(random.uniform(.12, .3)); mouse("mouseReleased", x2, y1 + 3)

def visit(name, url, kind):
    label = f"{name}-{kind}"; brave = browsers.preferred_browser(headless=False)
    args = ["--disable-component-update", *(MEMORY if kind == "events" else ("--use-angle=swiftshader-webgl", "--enable-unsafe-swiftshader"))]
    sb = worker._start_browser(headless=False, headed=True, browser_args=args, no_tt=True, browser_executable_path=brave)
    say = lambda *a: print(f"V|{label}|{time.monotonic()-t0:5.1f}|", *a, flush=True); t0 = time.monotonic()
    try:
        sb.get(url); last = None; tried = 0
        while time.monotonic() - t0 < 32:
            time.sleep(.3); html = ""
            with suppress(Exception): html = sb.get_page_source(); status = sb.evaluate(worker._STATUS_JS)
            now = (status, dd(html), len(html) // 20000)
            if now != last: say(now); last = now
            if status == 200 and len(html) > 20000: say("PASS"); break
            found = None
            with suppress(Exception): found = sb.evaluate(FRAME)
            if found and "/captcha/" in found and tried < 2 and time.monotonic() - t0 > 2.5 + tried * 11:
                tried += 1; src, fx, fy, fw, fh = json.loads(found); say("frame", fx, fy, fw, fh)
                with suppress(Exception): sb.save_screenshot(f"shots/{label}-{tried}a.png")
                try:
                    if kind == "screen": say("solve", sb.solve_captcha())
                    else:
                        tab = sb.get_active_tab(); sb.open_new_tab(url=src); time.sleep(1.2)
                        parts = json.loads(sb.evaluate(PARTS)); say(parts)
                        with suppress(Exception): sb.save_screenshot(f"shots/{label}-{tried}t.png")
                        sb.close_active_tab(); sb.switch_to_tab(tab); time.sleep(.3)
                        s, g = parts[0], parts[1]
                        drag(sb, fx + s[1] + s[3] / 2, fy + s[2] + s[4] / 2, fx + g[1] + g[3] / 2 + 22.5, 0)
                except Exception as e: say("failed", type(e).__name__, str(e)[:160])
                time.sleep(1.5)
                with suppress(Exception): sb.save_screenshot(f"shots/{label}-{tried}b.png")
        else: say("no")
    finally:
        with suppress(Exception): sb.driver.stop()

SITES = {"g2": "https://www.g2.com/", "trip": "https://www.tripadvisor.com/", "etsy": "https://www.etsy.com/", "pokemon": "https://www.pokemoncenter.com/"}
kind = sys.argv[1]
for name, url in SITES.items():
    try: visit(name, url, kind)
    except Exception as e: print(f"V|{name}-{kind}|ERR|{type(e).__name__} {str(e)[:200]}", flush=True)
