"""The fingerprint of Brave in memory with other switches, and on a virtual screen."""
import json, os, sys, time
from StealthPlex import browsers, clock, provision
from StealthPlex.progress import Messages
from StealthPlex.engines.seleniumbase import worker
provision.ensure_browser(Messages(False))
os.environ["TZ"] = clock.browser_zone() or ""
js = open("lab/fp.js", encoding="utf-8").read().replace("\n", "")
M = [a for a in browsers._IN_MEMORY_ARGS]
BLINK = "--blink-settings=primaryPointerType=4,availablePointerTypes=4,primaryHoverType=2,availableHoverTypes=2"
V = {"base": M, "blink": [*M, BLINK], "size": [*M, "--ozone-override-screen-size=1920,1080", "--window-size=1600,960", "--window-position=60,40"],
     "screeninfo": [*M, "--screen-info={1920x1080}", "--start-maximized"], "gl": [a for a in M if "angle" not in a and "swiftshader" not in a] + ["--use-gl=angle", "--use-angle=gl"],
     "vulkan": [a for a in M if "angle" not in a and "swiftshader" not in a] + ["--use-angle=vulkan"], "xvfb": ["--use-angle=swiftshader-webgl", "--enable-unsafe-swiftshader"]}
brave = browsers.find_brave(); print("args", M)
for name in sys.argv[1:]:
    t0 = time.monotonic(); sb = None
    try:
        sb = worker._start_browser(headless=False, headed=True, browser_args=["--disable-component-update", *V[name]], no_tt=True, browser_executable_path=brave)
        sb.get("https://example.com/"); time.sleep(.4)
        sb.evaluate(js)
        for _ in range(40):
            time.sleep(.2); t = sb.evaluate("window.__fp")
            if t: break
        d = json.loads(t); print("V|", name, round(time.monotonic() - t0, 1), json.dumps({k: d.get(k) for k in ("screen", "window", "visible", "media", "webgl", "webgpu", "voices", "devices", "fonts", "audioctx", "maxTouchPoints", "languages")}), flush=True)
    except Exception as e: print("V|", name, "ERR", type(e).__name__, str(e)[:200], flush=True)
    finally:
        if sb: sb.driver.stop()
