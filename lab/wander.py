"""The library's wait, with or without a mouse that moves about while a check is open."""
import os, random, sys, time
from contextlib import suppress
from types import SimpleNamespace
from StealthPlex import browsers, clock, provision
from StealthPlex.progress import Messages
from StealthPlex.engines.seleniumbase import worker
provision.ensure_browser(Messages(False)); os.makedirs("shots", exist_ok=True)
os.environ["TZ"] = clock.browser_zone() or ""; time.tzset()
name, url, moves = sys.argv[1], sys.argv[2], sys.argv[3] == "mouse"
T = time.monotonic(); say = lambda *a: print(f"W|{name}|{'mouse' if moves else 'still'}|{time.monotonic()-T:5.1f}|", *a, flush=True)
spot = [random.uniform(200, 700), random.uniform(150, 400)]; last = [None]; real = worker._other_check
def wander(sb):
    tx, ty = random.uniform(150, 1000), random.uniform(100, 600); n = random.randint(12, 22); x, y = spot
    for i in range(1, n + 1):
        f = i / n; f = f * f * (3 - 2 * f); worker._mouse(sb, "mouseMoved", x + (tx - x) * f + random.uniform(-2, 2), y + (ty - y) * f + random.uniform(-2, 2)); time.sleep(random.uniform(.008, .02))
    spot[:] = [tx, ty]
def check(sb, source):
    v = real(sb, source); now = (v, sb.evaluate(worker._STATUS_JS), len(source) // 3000, sb.get_title()[:40])
    if now != last[0]: say(now); last[0] = now
    if moves and v and v not in ("perimeterx",): wander(sb)
    return v
worker._other_check = check
with browsers.open_window(False) as w:
    sb = worker._start_browser(headless=False, headed=True, browser_args=[*w.args], no_tt=True, browser_executable_path=w.brave)
    try:
        worker._prepare(sb); sb.get(url)
        if moves: wander(sb)
        html = worker._wait_for_page(sb, time.monotonic() + 32, True); say("end", sb.evaluate(worker._STATUS_JS), len(html), sb.get_title()[:40])
        with suppress(Exception): sb.save_screenshot(f"shots/{name}-{sys.argv[3]}.png")
        if sb.evaluate(worker._STATUS_JS) != 200: open(f"shots/{name}-{sys.argv[3]}.html", "w").write(html[:200000])
    finally: sb.driver.stop()
