"""Which sign gives a Linux server away: graphics, time zone or the name of the system."""
import re, sys, tempfile, threading, time
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from StealthPlex import browsers, provision
from StealthPlex.detect import detect_block
from StealthPlex.engines.seleniumbase import engine as module
from StealthPlex.progress import Messages

provision.ensure_browser(Messages(True))
BRAVE = browsers.preferred_browser(headless=False)
SCREEN = ("--ozone-platform=headless", "--ozone-override-screen-size=1920,1080")
GL = ("--use-angle=swiftshader-webgl", "--enable-unsafe-swiftshader")
CROS = "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{}.0.0.0 Safari/537.36"
source = Path(module._WORKER_SCRIPT).read_text()
cros = source.replace('        sb.get(job["url"])', '''        agent = sb.evaluate("navigator.userAgent")
        from mycdp import emulation, network
        data = emulation.UserAgentMetadata("Chrome OS", "16868.42.0", "x86", "", False, bitness="64")
        sb.loop.run_until_complete(sb.page.send(network.set_user_agent_override(agent, platform="Linux x86_64", user_agent_metadata=data)))
        sb.get(job["url"])''').replace("parents[2]", "parents[0]")
assert cros != source
folder = Path(tempfile.mkdtemp()); (folder / "worker.py").write_text(cros)
import StealthPlex as package
(folder / "link").mkdir()
cros = cros.replace("str(Path(__file__).resolve().parents[0])", repr(package.__path__[0]))
(folder / "worker.py").write_text(cros)
local = threading.local()
CONFIGS = {"base": (True, None, False), "tz": (True, "America/New_York", False), "nogl": (False, None, False),
           "nogl+tz": (False, "America/New_York", False), "cros": (False, "America/New_York", True)}

@contextmanager
def window(headless, **_):
    gl, zone, is_cros = CONFIGS[local.config]
    args = ("--disable-component-update", *SCREEN, *(GL if gl else ()))
    if is_cros: args += ("--user-agent=" + CROS.format(MAJOR),)
    yield browsers.Window(False, BRAVE, args, env={"TZ": zone} if zone else {})
module.open_window = window

local.config = "base"
MAJOR = re.search(r"Chrome/(\d+)", module.SeleniumBaseEngine().request("GET", "https://example.com/").identity.user_agent)[1]
print("browser", MAJOR, BRAVE, flush=True)
SITES = sys.argv[1:]

def dd(text):
    m = re.search(r"dd\s*=\s*(\{.*?\})", text, re.S)
    return " ".join(re.findall(r"'(?:rt|t)'\s*:\s*[^,}]+", m[1])) if m else ""

def site(job):
    number, url = job
    names = list(CONFIGS); names = names[number % 5:] + names[:number % 5]
    for name in names:
        local.config = name; began = time.monotonic()
        engine = module.SeleniumBaseEngine(worker_script=folder / "worker.py") if CONFIGS[name][2] else module.SeleniumBaseEngine()
        try:
            r = engine.request("GET", url, timeout=25)
            b = detect_block(r)
            print(f"V|{url[8:40]:32}|{name:8}|{'no' if b else 'PASS':4}|{r.status_code}|{str(b):22}|{len(r.text):8}|{time.monotonic()-began:5.1f}s|{dd(r.text)}", flush=True)
        except Exception as e: print(f"V|{url[8:40]:32}|{name:8}|ERR|{type(e).__name__}: {str(e)[:150]}", flush=True)

with ThreadPoolExecutor(3) as pool: list(pool.map(site, enumerate(SITES)))
