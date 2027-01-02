"""The library's own way through PerimeterX's button, with pictures."""
import json, os, sys, time
from contextlib import suppress
from StealthPlex.engines.seleniumbase import worker
from StealthPlex import browsers, clock, provision
from StealthPlex.progress import Messages
provision.ensure_browser(Messages(False)); os.environ["TZ"] = clock.browser_zone() or ""; time.tzset()
url, out = sys.argv[1:3]; os.makedirs(out, exist_ok=True); T=time.monotonic(); n=[0]
say=lambda *a: print(f"H|{out}|{time.monotonic()-T:5.1f}|",*a,flush=True)
def shot(sb,tag):
    n[0]+=1
    with suppress(Exception): sb.save_screenshot(f"{out}/{n[0]}-{tag}.png")
real=worker._hold_button
def hold(sb,seconds):
    box=sb.evaluate(worker._BUTTON_JS)
    if not box: return False
    say("box",box); shot(sb,"before"); m=worker._mouse; t=[time.monotonic()]
    def mouse(sb2,kind,x,y,*,down=False):
        m(sb2,kind,x,y,down=down)
        if kind!="mouseMoved": say(kind,round(x),round(y))
        elif down and time.monotonic()-t[0]>1.5: t[0]=time.monotonic(); shot(sb2,"hold")
    worker._mouse=mouse
    try: r=real(sb,seconds)
    finally: worker._mouse=m
    time.sleep(1); shot(sb,"after"); say("frames",sb.evaluate("JSON.stringify([...document.querySelectorAll('#px-captcha iframe')].map(f=>[f.offsetWidth,f.offsetHeight,getComputedStyle(f).display]))")); return r
worker._BY_HAND={**worker._BY_HAND,"perimeterx":((hold,4.0),(hold,9.0))}
with browsers.open_window(False) as w:
    sb=worker._start_browser(headless=False,headed=True,browser_args=[*w.args],no_tt=True,browser_executable_path=w.brave)
    try:
        worker._prepare(sb); sb.get(url); html=worker._wait_for_page(sb,time.monotonic()+33,True); say("end",sb.evaluate(worker._STATUS_JS),len(html),sb.get_title()[:50]); shot(sb,"end")
    finally: sb.driver.stop()
