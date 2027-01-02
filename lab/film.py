"""The library's own way through DataDome's slider, with pictures."""
import json, os, sys, time
from contextlib import suppress
from StealthPlex import browsers, clock, provision
from StealthPlex.progress import Messages
from StealthPlex.engines.seleniumbase import worker
provision.ensure_browser(Messages(False)); os.makedirs("shots", exist_ok=True)
os.environ["TZ"] = clock.browser_zone(); time.tzset(); T = time.monotonic()
name, url = sys.argv[1:3]; say = lambda *a: print(f"S|{name}|{time.monotonic()-T:5.1f}|", *a, flush=True); shots = [0]
def shot(sb, tag):
    shots[0] += 1
    with suppress(Exception): sb.save_screenshot(f"shots/{name}-{shots[0]}-{tag}.png")
real, ask = worker._move_slider, worker._ask_frame
def ask_frame(sb, address, script):
    try: r = ask(sb, address, script); (r and say("frame", r)); return r
    except Exception as e: say("ask failed", type(e).__name__, str(e)[:150]); raise
def move(sb, seconds):
    if not sb.evaluate(worker._FRAME_JS): return False
    t = time.monotonic()
    try: r = real(sb, seconds)
    except Exception as e: say("move failed", type(e).__name__, str(e)[:150]); raise
    if r:
        say("moved in", round(time.monotonic() - t, 2)); shot(sb, "moved"); time.sleep(1); shot(sb, "later")
        say("targets", [(x.target.type_, x.target.url[:70]) for x in sb.driver.targets if x.target.type_ in ("iframe", "page")])
    return r
worker._ask_frame = ask_frame
worker._BY_HAND = {**worker._BY_HAND, "datadome": ((move, float(sys.argv[3])), (move, 1.8))}
from StealthPlex.browsers import open_window
kinds = sys.argv[4].split("+") if len(sys.argv) > 4 else []
EXTRA = ["--use-fake-device-for-media-stream"] if "devices" in kinds else []
KW = {"extension_dir": os.path.abspath("lab/ext")} if "gpu" in kinds else {}
with open_window(False) as w:
    worker._STARTED = time.monotonic()
    sb = worker._start_browser(headless=False, headed=True, browser_args=["--disable-component-update", *w.args, *EXTRA], no_tt=True, **KW, browser_executable_path=browsers.find_brave())
    try:
        worker._prepare(sb)
        if kinds and name == "pokemon1":
            sb.get("https://example.com/"); time.sleep(.3)
            say("fp", sb.evaluate("(()=>{const g=document.createElement('canvas').getContext('webgl');return g.getParameter(37446)})()"))
            sb.evaluate("navigator.mediaDevices?navigator.mediaDevices.enumerateDevices().then(d=>{window.__d=d.map(x=>x.kind).join()}):0"); time.sleep(.5); say("devices", sb.evaluate("window.__d"))
        sb.get(url); html = worker._wait_for_page(sb, time.monotonic() + 30, True); say("end", sb.evaluate(worker._STATUS_JS), len(html), sb.get_title()[:40]); shot(sb, "end")
    finally: sb.driver.stop()
