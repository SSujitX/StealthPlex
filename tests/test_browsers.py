"""Offline tests for browser engines, virtual display, proxy handling, and process cleanup."""

from __future__ import annotations

import base64
import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager, nullcontext, suppress
from pathlib import Path
from typing import Any
from unittest import mock

import StealthPlex.browsers as browsers
import StealthPlex.clock as clock
import StealthPlex.install as install_mod
import StealthPlex.processes as processes
from StealthPlex.engines.camoucat import CamoucatEngine
from StealthPlex.engines.camoucat import worker as camoucat_worker
from StealthPlex.engines.scrapling import ScraplingEngine, response_from_scrapling
from StealthPlex.engines.scrapling import engine as scrapling_engine
from StealthPlex.engines.scrapling import worker as scrapling_worker
from StealthPlex.engines.seleniumbase import SeleniumBaseEngine
from StealthPlex.engines.seleniumbase import engine as seleniumbase_engine
from StealthPlex.engines.seleniumbase import worker as seleniumbase_worker
from StealthPlex.engines.seleniumbase.engine import _proxy_options
from StealthPlex.exceptions import EngineUnavailable, FetchError
from StealthPlex.identity import Cookie, Identity

_FAKE_SCRAPLING_WORKER = r"""
import base64
import json
import os
import subprocess
import sys
import time

mode = os.environ.get("FAKE_SCRAPLING_MODE", "success")
pid_file = os.environ.get("FAKE_SCRAPLING_CHILD_PID_FILE", "")
job = json.loads(sys.stdin.read())

for arg in sys.argv:
    if "S3cr3t" in arg or "proxy.test" in arg:
        sys.stderr.write(f"LEAKED_IN_ARGV:{arg}\n")
        sys.exit(99)

if mode == "success":
    sys.stdout.write("partial noise without newline")
    sys.stdout.flush()
    payload = {
        "display": os.environ.get("DISPLAY"),
        "headless": job["headless"],
        "solve_cloudflare": job["solve_cloudflare"],
        "real_chrome": job["real_chrome"],
        "program": os.environ.get("SCRAPLING_EXECUTABLE_PATH"),
        "url": job["url"],
        "cookies": job["cookies"],
        "has_proxy": bool(job.get("proxy")),
    }
    body = json.dumps(payload).encode("utf-8")
    result = {
        "ok": True,
        "status": 200,
        "url": "https://www.shop.com/cart",
        "headers": {"content-type": "application/json", "x-worker": "scrapling"},
        "body_b64": base64.b64encode(body).decode("ascii"),
        "encoding": "utf-8",
        "cookies": [
            {"name": "wide", "value": "1", "domain": ".shop.com", "path": "/", "secure": True},
            {"name": "exact", "value": "2", "domain": "www.shop.com", "path": "/cart"},
            {"name": "parent_only", "value": "3", "domain": "shop.com", "path": "/"},
            {"name": "wrong_path", "value": "4", "domain": ".shop.com", "path": "/admin"},
            {"name": "other", "value": "5", "domain": ".other.com", "path": "/"},
        ],
        "identity": {
            "user_agent": "Mozilla/5.0 Chrome/159.0.0.0",
            "headers": {
                "sec-ch-ua": '"Chromium";v="159"',
                "sec-ch-ua-mobile": "?0",
                "sec-ch-ua-platform": '"Linux"',
            },
        },
    }
    sys.stdout.write("\nSTEALTHPLEX_RESULT " + json.dumps(result) + "\n")
    sys.exit(0)

if mode == "no_browser":
    result = {
        "ok": False,
        "error": "Error: BrowserType.launch: Executable doesn't exist at /tmp/chromium",
    }
    sys.stdout.write("\nSTEALTHPLEX_RESULT " + json.dumps(result) + "\n")
    sys.exit(1)

if mode == "error_with_secret":
    proxy = str(job.get("proxy") or "")
    result = {
        "ok": False,
        "error": f"connect failed via {proxy} (decoded S3cr3t!Pass)",
    }
    sys.stdout.write("\nSTEALTHPLEX_RESULT " + json.dumps(result) + "\n")
    sys.exit(1)

if mode == "hang_with_child":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    if pid_file:
        with open(pid_file, "w", encoding="utf-8") as fh:
            fh.write(f"{os.getpid()} {child.pid}")
    time.sleep(60)
"""

_FAKE_PAGE_WORKER = r"""
import json
import os
import sys

job = json.loads(sys.stdin.read())
final_url = os.environ.get("FAKE_FINAL_URL", job["url"])
result = {
    "ok": True,
    "status": 200,
    "url": final_url,
    "headers": {"content-type": "text/html"},
    "html": json.dumps(job),
    "cookies": [
        {"name": "wide", "value": "1", "domain": ".shop.com", "path": "/", "secure": True},
        {"name": "exact", "value": "2", "domain": "www.shop.com", "path": "/cart"},
        {"name": "parent_only", "value": "3", "domain": "shop.com", "path": "/"},
        {"name": "wrong_path", "value": "4", "domain": ".shop.com", "path": "/admin"},
        {"name": "other", "value": "5", "domain": ".other.com", "path": "/"},
    ],
    "user_agent": "Mozilla/5.0 Firefox/159.0",
    "client_hints": {"sec-ch-ua-mobile": "?0"},
}
sys.stdout.write("unterminated noise")
sys.stdout.write("\nSTEALTHPLEX_RESULT " + json.dumps(result) + "\n")
"""


def _write_script(tmp_dir: Path, name: str, code: str) -> Path:
    """Write a temporary fake worker script and return its path."""
    path = tmp_dir / name
    path.write_text(code, encoding="utf-8")
    return path


def _pid_alive(pid: int) -> bool:
    """Return True if a process with pid is still running."""
    if sys.platform == "win32":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == 259
            return False
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def test_scrapling_worker_success_display_and_identity() -> None:
    """Scrapling worker preserves body, identity, cookies, handle=None, and DISPLAY."""
    with tempfile.TemporaryDirectory() as tmp:
        worker = _write_script(Path(tmp), "fake_scrapling.py", _FAKE_SCRAPLING_WORKER)
        engine = ScraplingEngine(
            worker_script=worker,
            python_executable=sys.executable,
        )

        class _FakeXvfb:
            def __init__(self) -> None:
                self.stopped = False

            def poll(self) -> int | None:
                return 0 if self.stopped else None

            def terminate(self) -> None:
                self.stopped = True

            def wait(self, timeout: float | None = None) -> int:
                return 0

            def kill(self) -> None:
                self.stopped = True

        real_popen = subprocess.Popen

        def _selective_popen(cmd: list[str], *args: Any, **kwargs: Any) -> Any:
            if cmd and cmd[0] == "Xvfb":
                return _FakeXvfb()
            return real_popen(cmd, *args, **kwargs)

        def _fake_read_display(fd: int, _timeout: float = 10.0) -> str:
            os.close(fd)
            return "99"

        env_patch = {"FAKE_SCRAPLING_MODE": "success"}
        saved_display = os.environ.pop("DISPLAY", None)
        try:
            with (
                mock.patch.dict(os.environ, env_patch, clear=False),
                mock.patch.object(browsers, "without_display", return_value=True),
                mock.patch.object(browsers, "preferred_browser", return_value=None),
                mock.patch.object(browsers.shutil, "which", return_value="/usr/bin/Xvfb"),
                mock.patch.object(browsers.subprocess, "Popen", side_effect=_selective_popen),
                mock.patch.object(browsers, "_read_display_number", side_effect=_fake_read_display),
            ):
                resp = engine.request(
                    "GET",
                    "https://www.shop.com/start",
                    params={"q": "1"},
                    cookies={"req": "v"},
                    cookie_list=(Cookie("stored", "s", "shop.com"),),
                    proxy="http://alice:S3cr3t%21Pass@proxy.test:8080",
                    timeout=5.0,
                )
        finally:
            if saved_display is not None:
                os.environ["DISPLAY"] = saved_display
            else:
                os.environ.pop("DISPLAY", None)

        assert resp.handle is None
        assert resp.status_code == 200
        assert resp.url == "https://www.shop.com/cart"
        assert resp.headers["x-worker"] == "scrapling"
        assert resp.engine == "scrapling"
        assert resp.attempts == ("scrapling",)
        assert isinstance(resp.identity, Identity)
        assert resp.identity.user_agent == "Mozilla/5.0 Chrome/159.0.0.0"
        assert resp.identity.headers["sec-ch-ua"] == '"Chromium";v="159"'
        assert resp.identity.headers["sec-ch-ua-platform"] == '"Linux"'
        seen = json.loads(resp.text)
        assert seen["display"] == ":99"
        assert seen["headless"] is False
        assert seen["solve_cloudflare"] is True
        assert seen["url"] == "https://www.shop.com/start?q=1"
        assert seen["has_proxy"] is True
        assert resp.cookies == {"wide": "1", "exact": "2"}
        assert len(resp.cookie_list) == 5


def test_scrapling_worker_timeout_kills_process_tree() -> None:
    """Scrapling kills the worker AND its child process when the time limit expires."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        worker = _write_script(tmp_path, "fake_scrapling.py", _FAKE_SCRAPLING_WORKER)
        pid_file = tmp_path / "child.pid"
        engine = ScraplingEngine(
            worker_script=worker,
            python_executable=sys.executable,
        )
        proxy = "http://alice:S3cr3t%21Pass@proxy.test:8080"
        env = {
            "FAKE_SCRAPLING_MODE": "hang_with_child",
            "FAKE_SCRAPLING_CHILD_PID_FILE": str(pid_file),
        }
        start = time.monotonic()
        with mock.patch.dict(os.environ, env, clear=False):
            try:
                engine.request("GET", "https://slow.test/", proxy=proxy, timeout=1.0)
            except FetchError as exc:
                msg = str(exc)
                assert "timed out" in msg.lower()
                assert "S3cr3t" not in msg
            else:
                raise AssertionError("hanging scrapling worker must time out")
        assert time.monotonic() - start < 5.0
        assert pid_file.is_file(), "fake worker did not record pids"
        worker_pid, child_pid = (
            int(part) for part in pid_file.read_text(encoding="utf-8").strip().split()
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and (_pid_alive(worker_pid) or _pid_alive(child_pid)):
            time.sleep(0.05)
        assert not _pid_alive(worker_pid), f"worker process {worker_pid} survived kill"
        assert not _pid_alive(child_pid), f"child process {child_pid} survived kill"


def test_scrapling_worker_missing_browser_and_secret_redaction() -> None:
    """Missing browser raises EngineUnavailable; errors redact proxy passwords."""
    with tempfile.TemporaryDirectory() as tmp:
        worker = _write_script(Path(tmp), "fake_scrapling.py", _FAKE_SCRAPLING_WORKER)
        engine = ScraplingEngine(worker_script=worker, python_executable=sys.executable)
        with mock.patch.dict(os.environ, {"FAKE_SCRAPLING_MODE": "no_browser"}, clear=False):
            try:
                engine.request("GET", "https://example.test/", timeout=5.0)
            except EngineUnavailable as exc:
                assert exc.engine == "scrapling"
                assert "python -m StealthPlex install scrapling" in str(exc)
            else:
                raise AssertionError("missing browser must raise EngineUnavailable")

        proxy = "http://alice:S3cr3t%21Pass@proxy.test:8080"
        with mock.patch.dict(os.environ, {"FAKE_SCRAPLING_MODE": "error_with_secret"}, clear=False):
            try:
                engine.request("GET", "https://example.test/", proxy=proxy, timeout=5.0)
            except FetchError as exc:
                msg = str(exc)
                assert "S3cr3t!Pass" not in msg and "S3cr3t%21Pass" not in msg
            else:
                raise AssertionError("worker error must raise FetchError")


def test_scrapling_worker_helpers_and_newline() -> None:
    """Scrapling worker writes a leading newline and keeps body, identity, and cookies."""
    class _FakeUpstream:
        status = 201
        url = "https://www.shop.com/item"
        headers = {"Content-Type": "text/plain"}
        request_headers = {
            "User-Agent": "Mozilla/5.0 Chrome/159.0.0.0",
            "Sec-Ch-Ua": '"Chromium";v="159"',
            "Sec-Ch-Ua-Mobile": "?0",
        }
        body = b"hello-\xc3\xa9"
        encoding = "utf-8"
        cookies = (
            {"name": "a", "value": "1", "domain": ".shop.com", "path": "/", "secure": True},
        )

    fake_stdin = mock.MagicMock()
    fake_stdin.buffer = io.BytesIO(
        json.dumps({"url": "https://www.shop.com/item", "timeout_ms": 5000}).encode("utf-8")
    )
    fake_stdout = io.StringIO("unterminated")
    fake_stderr = io.StringIO()
    with (
        mock.patch.object(scrapling_worker, "sys", mock.MagicMock(
            stdin=fake_stdin, stdout=fake_stdout, stderr=fake_stderr,
        )),
        mock.patch("scrapling.fetchers.StealthyFetcher.fetch", return_value=_FakeUpstream()),
    ):
        code = scrapling_worker.main()
    assert code == 0
    written = fake_stdout.getvalue()
    assert "\nSTEALTHPLEX_RESULT " in written
    result_line = [ln for ln in written.splitlines() if ln.startswith("STEALTHPLEX_RESULT ")][-1]
    payload = json.loads(result_line.removeprefix("STEALTHPLEX_RESULT "))
    assert payload["ok"] is True
    assert base64.b64decode(payload["body_b64"]) == b"hello-\xc3\xa9"
    assert payload["identity"]["user_agent"] == "Mozilla/5.0 Chrome/159.0.0.0"
    assert payload["identity"]["headers"]["sec-ch-ua"] == '"Chromium";v="159"'
    assert payload["cookies"][0]["domain"] == ".shop.com"


def test_cookie_filtering_all_three_engines() -> None:
    """All three browser engines filter Response.cookies with cookie_matches."""
    raw_cookies = [
        {"name": "wide", "value": "1", "domain": ".shop.com", "path": "/", "secure": True},
        {"name": "exact", "value": "2", "domain": "www.shop.com", "path": "/cart"},
        {"name": "parent_only", "value": "3", "domain": "shop.com", "path": "/"},
        {"name": "wrong_path", "value": "4", "domain": ".shop.com", "path": "/admin"},
        {"name": "other", "value": "5", "domain": ".other.com", "path": "/"},
    ]

    # 1. SeleniumBase: evilshop.com must NOT receive shop.com cookies
    with tempfile.TemporaryDirectory() as tmp:
        worker = _write_script(Path(tmp), "fake_seleniumbase.py", _FAKE_PAGE_WORKER)
        sb_engine = SeleniumBaseEngine(worker_script=worker)
        for page, expected in (
            ("https://evilshop.com/cart", {}),
            ("https://www.shop.com/cart", {"wide": "1", "exact": "2"}),
            ("http://www.shop.com/cart", {"exact": "2"}),
        ):
            with mock.patch.dict(os.environ, {"FAKE_FINAL_URL": page}, clear=False):
                sb_resp = sb_engine.request("GET", "https://www.shop.com/cart", timeout=5.0)
            assert sb_resp.cookies == expected, (page, sb_resp.cookies)
            assert sb_resp.url == page and len(sb_resp.cookie_list) == 5
            assert sb_resp.identity == Identity(
                "Mozilla/5.0 Firefox/159.0", {"sec-ch-ua-mobile": "?0"}
            )

    # 2. Scrapling response_from_scrapling
    class _FakeScraplingResp:
        status = 200
        url = "https://www.shop.com/cart"
        headers: dict[str, str] = {}
        request_headers: dict[str, str] = {}
        body = b"ok"
        encoding = "utf-8"
        cookies = tuple(raw_cookies)

    sc_resp = response_from_scrapling(_FakeScraplingResp())  # type: ignore[arg-type]
    assert sc_resp.cookies == {"wide": "1", "exact": "2"}
    assert len(sc_resp.cookie_list) == 5

    # 3. Camoucat: host_only cookie for shop.com must NOT match www.shop.com
    with tempfile.TemporaryDirectory() as tmp:
        worker = _write_script(Path(tmp), "fake_camoucat.py", _FAKE_PAGE_WORKER)
        cam_engine = CamoucatEngine(worker_script=worker, python_executable=sys.executable)
        with mock.patch.dict(
            os.environ,
            {"FAKE_FINAL_URL": "https://www.shop.com/cart"},
            clear=False,
        ):
            cam_resp = cam_engine.request("GET", "https://www.shop.com/cart", timeout=5.0)
        assert cam_resp.cookies == {"wide": "1", "exact": "2"}
        assert len(cam_resp.cookie_list) == 5


def test_brave_is_found_and_preferred_on_linux() -> None:
    """Linux prefers Brave in a window; else it only replaces a missing Chrome."""
    with tempfile.TemporaryDirectory() as tmp:
        unix, windows = Path(tmp) / "brave", Path(tmp) / browsers._BRAVE_ON_WINDOWS
        windows.parent.mkdir(parents=True)
        for file in (unix, windows):
            file.touch()
        places = {name: tmp for name in browsers._WINDOWS_ROOTS}
        for platform, chrome, headless, expected in (
            ("linux", True, False, str(unix)),
            ("linux", False, False, str(unix)),
            ("linux", True, True, None),
            ("linux", False, True, str(unix)),
            ("win32", True, False, None),
            ("win32", False, False, str(windows)),
            ("darwin", True, False, None),
            ("darwin", False, True, str(unix)),
        ):
            with (
                mock.patch.object(browsers.sys, "platform", platform),
                mock.patch.object(browsers, "has_chrome", return_value=chrome),
                mock.patch.object(browsers, "_BRAVE_PATHS", (str(unix),)),
                mock.patch.dict(os.environ, places),
            ):
                found = browsers.preferred_browser(headless=headless)
            assert found == expected, (platform, chrome, headless, found)
        with (
            mock.patch.object(browsers.sys, "platform", "linux"),
            mock.patch.object(browsers, "_BRAVE_PATHS", (str(Path(tmp) / "missing"),)),
        ):
            assert browsers.preferred_browser(headless=False) is None


def test_seleniumbase_starts_the_preferred_browser() -> None:
    """The worker gets Brave and its switches next to the proxy, and nothing for Chrome."""
    with tempfile.TemporaryDirectory() as tmp:
        worker = _write_script(Path(tmp), "fake_seleniumbase.py", _FAKE_PAGE_WORKER)
        engine = SeleniumBaseEngine(worker_script=worker)
        path, switch = "/opt/brave.com/brave/brave", "--proxy-server=https://proxy.test:8443"
        brave = {"browser_executable_path": path}
        quiet = "--disable-component-update"
        for found, proxy, expected in (
            (path, "http://proxy.test:80", {"proxy": "proxy.test:80", "browser_args": [quiet]}),
            (path, "https://proxy.test:8443", {"browser_args": [switch, quiet]}),
            (None, "http://proxy.test:80", {"proxy": "proxy.test:80", "browser_args": [quiet]}),
            (None, "https://proxy.test:8443", {"browser_args": [switch, quiet]}),
        ):
            with (
                mock.patch.object(browsers, "without_display", return_value=False),
                mock.patch.object(browsers, "preferred_browser", return_value=found),
            ):
                answer = engine.request("GET", "https://www.shop.com/", timeout=5.0, proxy=proxy)
            options = json.loads(answer.text)["options"]
            expected |= {"no_tt": True} | (brave if found else {})
            assert options == expected, (found, proxy, options)


def test_window_on_every_kind_of_machine() -> None:
    """Brave needs no screen; Chrome gets one from Xvfb, or hides when there is none."""
    path, memory = "/opt/brave", "--ozone-platform=headless"
    for no_screen, brave, xvfb, headless, expected in (
        (False, None, False, None, (False, None, False, {})),
        (False, path, False, True, (True, path, False, {})),
        (True, path, False, None, (False, path, True, {})),
        (True, path, True, False, (False, path, True, {})),
        (True, path, True, True, (True, path, False, {})),
        (True, None, True, None, (False, None, False, {"DISPLAY": ":5"})),
        (True, None, False, None, (True, None, False, {})),
        (True, None, False, False, (False, None, False, {})),
    ):
        screen = browsers.Screen(xvfb, {"DISPLAY": ":5"} if xvfb else {})
        with (
            mock.patch.object(browsers, "without_display", return_value=no_screen),
            mock.patch.object(browsers, "preferred_browser", return_value=brave),
            mock.patch.object(browsers, "virtual_display", lambda s=screen: nullcontext(s)),
            mock.patch.object(browsers, "browser_zone", return_value="Asia/Tokyo") as zone,
            browsers.open_window(headless, "http://h:1") as window,
        ):
            zone.assert_called_once_with("http://h:1", 60.0)
            assert window.env.pop("TZ") == "Asia/Tokyo", "every browser shows the same clock"
            found = (window.hidden, window.brave, memory in window.args, window.env)
        assert found == expected, (no_screen, brave, xvfb, headless, found)


def test_time_zone_fits_the_address() -> None:
    """A server set to UTC, and a browser behind a proxy, show the zone of their address."""
    utc, home, proxy = ("UTC", "UTC"), ("CET", "CEST"), "http://user:secret@proxy.test:1"
    texas, nobody = '{"country":"US","timezone":"America/Chicago","asn":1}', OSError("offline")
    strange = '{"timezone":"; rm"}'

    def only(country: str) -> tuple[Any, str]:
        """The first address fails, the second one knows the country."""
        return nobody, f"fl=1\nip=::1\nloc={country}\ntls=1\n"

    for system, names, way, answers, same, expected in (
        ("linux", utc, None, (texas,), False, "America/Chicago"),
        ("linux", utc, None, only("DE"), False, "Europe/Berlin"),
        ("linux", utc, None, (strange, only("DE")[1]), False, "Europe/Berlin"),
        ("linux", utc, None, (nobody, nobody), False, "America/New_York"),
        ("linux", utc, None, only("XX"), False, "America/New_York"),
        ("linux", utc, proxy, only("JP"), False, "Asia/Tokyo"),
        ("linux", home, None, (), False, None),
        ("linux", home, proxy, (texas,), False, "America/Chicago"),
        ("linux", home, proxy, (texas,), True, None),
        ("linux", home, proxy, (nobody, nobody), False, None),
        ("darwin", home, proxy, only("JP"), False, "Asia/Tokyo"),
        ("win32", utc, proxy, (), False, None),
    ):
        with (
            mock.patch.object(clock.sys, "platform", system),
            mock.patch.object(clock.time, "tzname", names),
            mock.patch.object(clock, "_is_same_time", return_value=same),
            mock.patch.object(clock, "_ask", side_effect=answers) as ask,
            mock.patch.dict(clock._known, clear=True),
        ):
            # The second question is answered from memory.
            found = (clock.browser_zone(way), clock.browser_zone(way))
        assert found == (expected, expected), (system, names, way, answers, found)
        assert ask.call_count == len(answers)
        assert all(call.args[1] == way for call in ask.call_args_list)


def test_time_zone_never_holds_up_a_request() -> None:
    """A slow answer is waited for only a moment, not at all when cancelled, and kept."""
    asked, answer, cancelled = threading.Event(), threading.Event(), threading.Event()

    def slow(*_: Any) -> str:
        asked.set()
        answer.wait(20)
        return '{"timezone":"America/Chicago"}'

    with (
        mock.patch.object(clock.sys, "platform", "linux"),
        mock.patch.object(clock.time, "tzname", ("UTC", "UTC")),
        mock.patch.object(clock, "_ask", side_effect=slow),
        mock.patch.dict(clock._known, clear=True),
    ):
        started = time.monotonic()
        assert clock.browser_zone(None, 2.0) == "America/New_York"
        assert asked.is_set() and 0.4 < time.monotonic() - started < 2.0
        cancelled.set()
        token = processes.STOP.set(cancelled)
        try:
            started = time.monotonic()
            clock.browser_zone(None, 60.0)
            assert time.monotonic() - started < 1.0
        finally:
            processes.STOP.reset(token)
        answer.set()
        end = time.monotonic() + 10
        while None not in clock._known and time.monotonic() < end:
            time.sleep(0.01)
        assert clock.browser_zone(None, 2.0) == "America/Chicago"
        for number in range(3 * clock._MOST_KNOWN):
            clock._find_zone(f"http://proxy.test:{number}")
        assert len(clock._known) <= clock._MOST_KNOWN


def test_cancelled_request_starts_no_browser() -> None:
    """A request cancelled before its browser starts never starts it."""
    cancelled = threading.Event()
    cancelled.set()
    token = processes.STOP.set(cancelled)
    try:
        with mock.patch.object(processes.subprocess, "Popen") as start:
            processes.run_worker("fake", sys.executable, Path("worker.py"), {}, 20.0)
    except FetchError as exc:
        assert "cancelled" in str(exc) and not start.called
    else:
        raise AssertionError("a cancelled request must end")
    finally:
        processes.STOP.reset(token)


def test_browser_gets_only_the_time_that_is_left() -> None:
    """What the window and its time zone take counts as time of the browser."""
    jobs: list[dict[str, Any]] = []

    @contextmanager
    def slow_window(*_: Any, **__: Any) -> Iterator[Any]:
        time.sleep(0.5)
        yield mock.Mock(args=(), brave=None, hidden=False, env={})

    def worker(*args: Any, **_: Any) -> dict[str, Any]:
        jobs.append(args[3])
        return {"ok": False, "error": "enough"}

    for module, engine in (
        (seleniumbase_engine, SeleniumBaseEngine()), (scrapling_engine, ScraplingEngine()),
    ):
        with (
            mock.patch.object(module, "open_window", slow_window),
            mock.patch.object(module, "run_worker", worker),
            suppress(FetchError),
        ):
            engine.request("GET", "https://example.test/", timeout=5.0)
    left = jobs[0]["timeout"], jobs[1]["timeout_ms"] / 1000
    assert all(4.0 < seconds <= 4.55 for seconds in left), left


def test_browser_that_starts_late_gets_another_try() -> None:
    """The very first start of a browser may fail; a broken browser still ends with its error."""
    import types

    for failures, good in ((0, True), (2, True), (9, False)):
        starts: list[int] = []

        def chrome(
            _url: str, failures: int = failures, starts: list[int] = starts, **_: Any
        ) -> str:
            starts.append(1)
            if len(starts) <= failures:
                raise IndexError("list index out of range")
            return "browser"

        modules = {
            "seleniumbase": types.SimpleNamespace(sb_cdp=types.SimpleNamespace(Chrome=chrome)),
            "seleniumbase.undetected.cdp_driver.browser": types.SimpleNamespace(
                get_registered_instances=set
            ),
        }
        with (
            mock.patch.dict(sys.modules, modules),
            mock.patch.object(seleniumbase_worker.time, "sleep"),
        ):
            found = None
            with suppress(IndexError):
                found = seleniumbase_worker._start_browser()
        assert (found == "browser") is good, (failures, found)
        assert len(starts) == min(failures + 1, seleniumbase_worker._START_TRIES)


def test_pass_of_brave_never_goes_to_chrome() -> None:
    """The engine starts Brave or Chrome, and only the one that earned a pass gets it."""
    brave = Identity("Mozilla/5.0 Chrome/159.0.0.0", {"sec-ch-ua": '"Brave";v="159"'})
    chrome = Identity("Mozilla/5.0 Chrome/159.0.0.0", {"sec-ch-ua": '"Google Chrome";v="159"'})
    saved = tuple(Cookie(name, "1", "a.test") for name in ("cf_clearance", "basket"))
    with tempfile.TemporaryDirectory() as tmp:
        worker = _write_script(Path(tmp), "fake_seleniumbase.py", _FAKE_PAGE_WORKER)
        engine = SeleniumBaseEngine(worker_script=worker)
        for path, identity, expected in (
            ("/opt/brave.com/brave/brave", brave, ["basket", "cf_clearance"]),
            ("/opt/brave.com/brave/brave", chrome, ["basket"]),
            (None, chrome, ["basket", "cf_clearance"]),
            (None, brave, ["basket"]),
        ):
            with mock.patch.object(browsers, "preferred_browser", return_value=path):
                answer = engine.request(
                    "GET", "https://a.test/", timeout=5.0, cookie_list=saved, identity=identity
                )
            sent = sorted(c["name"] for c in json.loads(answer.text)["cookies"])
            assert sent == expected, (path, identity, sent)


def test_status_names_the_browsers() -> None:
    """The status command lists the browsers and says when one is set up by itself."""
    brave, own = "/opt/brave.com/brave/brave", "/home/me/.stealthplex/browsers/brave-1/brave"
    for platform, chrome, installed, managed, expected, advice in (
        ("win32", True, None, None, "Browsers: Chrome", False),
        ("win32", False, None, None, "Browsers: none", True),
        ("linux", True, None, None, "Browsers: Chrome", True),
        ("linux", True, brave, None, "Browsers: Chrome, Brave", False),
        ("linux", False, None, own, "Browsers: Brave set up by StealthPlex", False),
    ):
        with (
            mock.patch.object(install_mod.sys, "platform", platform),
            mock.patch.object(install_mod, "has_chrome", return_value=chrome),
            mock.patch.object(install_mod, "installed_brave", return_value=installed),
            mock.patch.object(install_mod, "find_managed_brave", return_value=managed),
        ):
            line = install_mod.browser_line()
        assert line.startswith(expected), line
        assert ("python -m StealthPlex install" in line) is advice, line


def test_seleniumbase_proxy_formats_and_errors() -> None:
    """SeleniumBase translates supported proxies and rejects unsupported ones cleanly."""
    assert _proxy_options("http://proxy.test:8080") == {"proxy": "proxy.test:8080"}
    assert _proxy_options("proxy.test:8080") == {"proxy": "proxy.test:8080"}
    assert _proxy_options("http://alice:S3cr3t%21Pass@proxy.test:8080") == {
        "proxy": "alice:S3cr3t!Pass@proxy.test:8080"
    }
    assert _proxy_options("https://proxy.test:8443") == {
        "browser_args": ["--proxy-server=https://proxy.test:8443"]
    }
    assert _proxy_options("https://alice:S3cr3t%21Pass@proxy.test:8443") == {
        "proxy": "alice:S3cr3t!Pass@https://proxy.test:8443"
    }
    assert _proxy_options("socks5://proxy.test:1080") == {"proxy": "socks5://proxy.test:1080"}
    assert _proxy_options("socks5h://proxy.test:1080") == {"proxy": "socks5://proxy.test:1080"}
    assert _proxy_options("socks5://tor:9050") == {
        "browser_args": ["--proxy-server=socks5://tor:9050"]
    }

    # Verify against the real installed seleniumbase proxy_helper when available
    try:
        from seleniumbase.core import proxy_helper
    except ImportError:
        pass
    else:
        assert proxy_helper.validate_proxy_string("proxy.test:8080") == "proxy.test:8080"
        assert proxy_helper.validate_proxy_string("socks5://proxy.test:1080") == (
            "socks5://proxy.test:1080"
        )
        https_auth = _proxy_options("https://alice:S3cr3t%21Pass@proxy.test:8443")["proxy"]
        assert https_auth.split("@")[0].split(":") == ["alice", "S3cr3t!Pass"]
        assert proxy_helper.validate_proxy_string(
            https_auth.split("@")[1], keep_scheme=True
        ) == ("proxy.test:8443", "https")

    bad_cases = (
        ("socks5://alice:S3cr3t%21Pass@proxy.test:1080", ("S3cr3t!Pass", "S3cr3t%21Pass")),
        ("http://alice:p%40ss@proxy.test:8080", ("p@ss", "p%40ss")),
        ("http://alice:a%3Ab@proxy.test:8080", ("a:b", "a%3Ab")),
        ("http://alice:p%22ss@proxy.test:8080", ('p"ss', "p%22ss")),
        ("http://alice:p%5Css@proxy.test:8080", ("p\\ss", "p%5Css")),
        ("ftp://alice:S3cr3t%21Pass@proxy.test:21", ("S3cr3t!Pass", "S3cr3t%21Pass")),
        ("http://alice:S3cr3t%21Pass@proxy.test", ("S3cr3t!Pass", "S3cr3t%21Pass")),
        ("http://[::1]:8080", ()),
    )
    for bad_proxy, secrets in bad_cases:
        try:
            _proxy_options(bad_proxy)
        except FetchError as exc:
            msg = str(exc)
            for secret in secrets:
                assert secret not in msg, f"secret leaked for {bad_proxy}: {msg}"
            assert "alice" not in msg, f"user leaked for {bad_proxy}: {msg}"
        else:
            raise AssertionError(f"expected FetchError for {bad_proxy}")


def test_virtual_display_pipes_screen_and_kill() -> None:
    """virtual_display closes pipes, leaves this program's DISPLAY alone and kills Xvfb."""
    # 1. Popen failure closes both pipe ends
    closed: list[int] = []
    with (
        mock.patch.object(browsers.sys, "platform", "linux"),
        mock.patch.dict(os.environ, {}, clear=False),
        mock.patch.object(browsers.shutil, "which", return_value="/usr/bin/Xvfb"),
        mock.patch.object(browsers.os, "pipe", return_value=(101, 102)),
        mock.patch.object(browsers.os, "close", side_effect=closed.append),
        mock.patch.object(browsers.subprocess, "Popen", side_effect=OSError("spawn failed")),
    ):
        os.environ.pop("DISPLAY", None)
        try:
            with browsers.virtual_display():
                pass
        except OSError:
            pass
        else:
            raise AssertionError("Popen failure must propagate")
    assert set(closed) == {101, 102}, f"both pipes must close, got {closed}"

    # 2. The screen is only for the browser; a hung Xvfb is killed
    class _StubbornXvfb:
        def __init__(self) -> None:
            self.terminated = False
            self.killed = False

        def poll(self) -> int | None:
            return 0 if self.killed else None

        def terminate(self) -> None:
            self.terminated = True

        def wait(self, timeout: float | None = None) -> int:
            if not self.killed:
                raise subprocess.TimeoutExpired("Xvfb", timeout or 1)
            return -9

        def kill(self) -> None:
            self.killed = True

    def _close_and_return(value: str) -> Any:
        def _reader(fd: int, _timeout: float = 10.0) -> str:
            os.close(fd)
            return value

        return _reader

    stubborn = _StubbornXvfb()
    saved_display = os.environ.get("DISPLAY")
    os.environ["DISPLAY"] = ""
    try:
        with (
            mock.patch.object(browsers.sys, "platform", "linux"),
            mock.patch.object(browsers.shutil, "which", return_value="/usr/bin/Xvfb"),
            mock.patch.object(browsers.subprocess, "Popen", return_value=stubborn),
            mock.patch.object(
                browsers, "_read_display_number", side_effect=_close_and_return("77")
            ),
            mock.patch.object(browsers, "_STOP_TIMEOUT", 0.05),
        ):
            try:
                with browsers.virtual_display() as screen:
                    assert screen == browsers.Screen(True, {"DISPLAY": ":77"})
                    assert os.environ.get("DISPLAY") == "" and browsers.without_display()
                    raise RuntimeError("body boom")
            except RuntimeError as exc:
                assert str(exc) == "body boom"
            else:
                raise AssertionError("with body exception must not be hidden")
        assert stubborn.terminated and stubborn.killed
    finally:
        if saved_display is None:
            os.environ.pop("DISPLAY", None)
        else:
            os.environ["DISPLAY"] = saved_display

    # 3. Display number timeout yields False, leaves DISPLAY alone, and stops Xvfb
    class _SilentXvfb:
        def __init__(self) -> None:
            self.terminated = False

        def poll(self) -> int | None:
            return 0 if self.terminated else None

        def terminate(self) -> None:
            self.terminated = True

        def wait(self, timeout: float | None = None) -> int:
            return 0

        def kill(self) -> None:
            self.terminated = True

    silent = _SilentXvfb()
    saved_display = os.environ.pop("DISPLAY", None)
    try:
        with (
            mock.patch.object(browsers.sys, "platform", "linux"),
            mock.patch.object(browsers.shutil, "which", return_value="/usr/bin/Xvfb"),
            mock.patch.object(browsers.subprocess, "Popen", return_value=silent),
            mock.patch.object(browsers, "_read_display_number", side_effect=_close_and_return("")),
        ):
            with browsers.virtual_display() as screen:
                assert screen == browsers.Screen(visible=False)
                assert silent.terminated
    finally:
        if saved_display is not None:
            os.environ["DISPLAY"] = saved_display


def test_read_display_number_timeout_linux() -> None:
    """Real pipe read times out cleanly on POSIX without hanging forever."""
    if os.name == "nt":
        print("  skipped test_read_display_number_timeout_linux: requires POSIX pipe select")
        return
    r_fd, w_fd = os.pipe()
    start = time.monotonic()
    try:
        assert browsers._read_display_number(r_fd, timeout=0.15) == ""
        assert time.monotonic() - start < 2.0
    finally:
        os.close(w_fd)
    r_fd2, w_fd2 = os.pipe()
    os.write(w_fd2, b"42\n")
    os.close(w_fd2)
    assert browsers._read_display_number(r_fd2, timeout=1.0) == "42"


def test_seleniumbase_wait_for_page_ready_state() -> None:
    """Only a loaded document that stays open while its source is read counts."""
    class _FakeSB:
        def __init__(self, documents: list[Any], sources: list[str]) -> None:
            self.documents, self.sources = documents, sources

        def evaluate(self, _script: str) -> Any:
            return self.documents.pop(0)

        def get_page_source(self) -> str:
            return self.sources.pop(0)

        def solve_captcha(self) -> None:
            pass

    wait_for_page = seleniumbase_worker._wait_for_page
    with mock.patch.object(seleniumbase_worker.time, "sleep"):
        loading = _FakeSB([None, 0, RuntimeError("no page"), 100.5, 100.5], ["a", "b", "c", "ok"])
        assert wait_for_page(loading, time.monotonic() + 5, False) == "ok"

        # The check is passed between the first question and the source.
        replaced = _FakeSB([100.5, 200.5, 200.5, 200.5], ["half a page", "whole page"])
        assert wait_for_page(replaced, time.monotonic() + 5, False) == "whole page"

        sb_stuck_none = _FakeSB([], [])
        sb_stuck_none.evaluate = lambda _s: None  # type: ignore[method-assign]
        sb_stuck_none.get_page_source = lambda: "x"  # type: ignore[method-assign]
        start = time.monotonic()
        wait_for_page(sb_stuck_none, start + 0.15, False)
        assert time.monotonic() - start >= 0.12


def test_browser_waits_for_checks_of_other_companies() -> None:
    """A check that runs by itself gets time; a normal page with the same script does not wait."""
    check = (
        "<html><script>awsWafCookieDomainList = []</script><div id='challenge-container'></div>"
        "<script>AwsWafIntegration.saveReferrer()</script></html>"
    )
    shop = "<html><script src='/_Incapsula_Resource?x'></script>" + "text " * 5000 + "</html>"

    class _Page:
        def __init__(self, status: int, sources: list[str]) -> None:
            self.status, self.sources, self.looks = status, sources, 0

        def evaluate(self, script: str) -> Any:
            return self.status if "responseStatus" in script else 100.5

        def get_page_source(self) -> str:
            self.looks += 1
            return self.sources.pop(0) if len(self.sources) > 1 else self.sources[0]

    wait_for_page = seleniumbase_worker._wait_for_page
    with mock.patch.object(seleniumbase_worker.time, "sleep"):
        end = time.monotonic() + 30
        assert wait_for_page(_Page(202, [check, check, "real"]), end, True) == "real"
        small = "<html><script src='/_Incapsula_Resource?x'></script><h1>Shop</h1></html>"
        for page in (shop, small, "<title>A</title><p>It loads /a/ips.js</p>"):
            normal = _Page(200, [page])
            assert wait_for_page(normal, end, True) == page and normal.looks == 1, page[:80]
        article = "<h1>Akamai</h1><p>The page has an element sec-if-cpt-container.</p>"
        assert wait_for_page(_Page(200, [article, "real"]), end, True) == article
        akamai = "<div id='sec-if-cpt-container'>Powered and protected by</div>"
        bare = "<html><script>KPSDK={}</script><script src='/1/ips.js'></script></html>"
        frame = "<iframe src='/_Incapsula_Resource?a=1'>Incapsula incident ID: 12345</iframe>"
        for page in (akamai, bare, frame):
            assert wait_for_page(_Page(200, [page, page, "real"]), end, True) == "real", page
        with mock.patch.object(seleniumbase_worker, "_OTHER_CHECKS_TIME", 0.1):
            began = time.monotonic()
            assert wait_for_page(_Page(403, [check]), end, True) == check
            assert time.monotonic() - began < 5
        script = "<script>var dd={'rt':'%s','t':'%s','host':'geo.captcha-delivery.com'}</script>"
        running, banned = script % ("i", "fe"), script % ("c", "bv")
        assert wait_for_page(_Page(403, [running, "real"]), end, True) == "real"
        assert wait_for_page(_Page(403, [banned, "real"]), end, True) == banned
        strange = "<title>One moment</title><script>check()</script><p>We look at you.</p>"
        assert wait_for_page(_Page(403, [strange, strange, "real"]), end, True) == "real"
        plain = _Page(403, ["<h1>Forbidden</h1>", "real"])
        assert wait_for_page(plain, end, True) == "<h1>Forbidden</h1>"
        with mock.patch.object(seleniumbase_worker, "_UNKNOWN_TIME", 0.1):
            assert wait_for_page(_Page(403, [strange]), time.monotonic() + 5, True) == strange


def test_perimeterx_button_is_held() -> None:
    """PerimeterX's button is held down until the page opens, twice at most."""
    captcha = "<title>Denied</title><div id='px-captcha'><iframe></iframe></div>"

    class _Page:
        def __init__(self, opens_after: int) -> None:
            self.opens_after, self.mouse = opens_after, list[Any]()
            self.loop, self.page = self, self

        def evaluate(self, script: str) -> Any:
            if script == seleniumbase_worker._BUTTON_JS:
                return "[100, 200, 600, 100]"
            return 403 if "responseStatus" in script else 100.5

        def get_page_source(self) -> str:
            holds = sum(event["type"] == "mouseReleased" for event in self.mouse)
            return "real" if holds >= self.opens_after else captcha

        def send(self, command: Any) -> None:
            self.mouse.append(next(command)["params"])

        def run_until_complete(self, _sent: None) -> None:
            pass

    worker, clock = seleniumbase_worker, [1000.0]

    def sleep(seconds: float) -> None:
        clock[0] += seconds

    with (
        mock.patch.object(worker.time, "sleep", sleep),
        mock.patch.object(worker.time, "monotonic", lambda: clock[0]),
    ):
        for opens_after, solve, holds, result in (
            (1, True, 1, "real"), (2, True, 2, "real"), (3, True, 2, captcha),
            (1, False, 0, captcha),
        ):
            page, began = _Page(opens_after), clock[0]
            assert worker._wait_for_page(page, clock[0] + 60, solve) == result
            kinds = [event["type"] for event in page.mouse]
            assert kinds.count("mousePressed") == kinds.count("mouseReleased") == holds
            assert clock[0] - began < 30, "a captcha that does not open must not take for ever"
            for event in page.mouse:
                if event["type"] == "mousePressed":
                    # A button at the left of its box and one in the middle both hold this point.
                    assert 280 <= event["x"] <= 370 and 240 <= event["y"] <= 260, event
        short = _Page(1)
        assert worker._wait_for_page(short, clock[0] + 3, True) == captcha and not short.mouse


def test_datadome_slider_is_moved_to_its_end() -> None:
    """DataDome's slider is drawn inside its frame, twice at most, and never for a ban."""
    check = "<script>var dd={'rt':'c','t':'fe','host':'geo.captcha-delivery.com'}</script>"
    worker, now = seleniumbase_worker, [1000.0]
    parts = "[[500, 300], [720, 300]]"

    class _Page:
        def __init__(self, opens_after: int, parts: str) -> None:
            self.opens_after, self.parts = opens_after, parts
            self.mouse, self.asked = list[Any](), list[str]()
            self.loop = self.page = self.driver = self
            address = "https://geo.captcha-delivery.com/captcha/?a=1"
            frame = mock.Mock(websocket_url="ws://h:1/devtools/iframe/7")
            frame.target.configure_mock(type_="iframe", url=address)
            frame.send = self._answer
            other, gone = mock.Mock(), mock.Mock()
            other.target.configure_mock(type_="iframe", url="https://ads.test/")
            # The frame of an earlier page stays in the list, and nobody answers there.
            gone.target.configure_mock(type_="iframe", url=address)
            gone.send.side_effect = ConnectionError("this frame is gone")
            self.targets, self.frame = [other, gone, frame, gone], frame

        def _answer(self, command: Any) -> Any:
            self.asked.append(next(command)["params"]["expression"])
            return mock.Mock(value=self.parts), None

        def update_targets(self) -> None:
            pass

        def evaluate(self, script: str) -> Any:
            if script == worker._FRAME_JS:
                return "[10, 20]"
            return 403 if "responseStatus" in script else 100.5

        def get_page_source(self) -> str:
            moves = sum(event["type"] == "mouseReleased" for event in self.mouse)
            return "real" if moves >= self.opens_after else check

        def send(self, command: Any) -> None:
            self.mouse.append(next(command)["params"])

        def run_until_complete(self, sent: Any) -> Any:
            return sent

    def sleep(seconds: float) -> None:
        now[0] += seconds

    with (
        mock.patch.object(worker.time, "sleep", sleep),
        mock.patch.object(worker.time, "monotonic", lambda: now[0]),
    ):
        for opens_after, solve, found, moves, result in (
            (1, True, parts, 1, "real"), (2, True, parts, 2, "real"), (3, True, parts, 2, check),
            (1, False, parts, 0, check), (1, True, "", 0, check),
        ):
            page, began = _Page(opens_after, found), now[0]
            assert worker._wait_for_page(page, now[0] + 60, solve) == result
            kinds = [event["type"] for event in page.mouse]
            assert kinds.count("mousePressed") == kinds.count("mouseReleased") == moves
            assert now[0] - began < 30, "a captcha that does not open must not take for ever"
            assert set(page.asked) <= {worker._SLIDER_JS}
            pressed = None
            for event in page.mouse:
                # A real mouse reports whole points, and a force while its button is down.
                assert event["x"] == int(event["x"]) and event["y"] == int(event["y"]), event
                assert event.get("force") == (0.5 if event["buttons"] else None), event
                if event["type"] == "mousePressed":
                    pressed = event
                    assert 500 <= event["x"] <= 520 and 313 <= event["y"] <= 327, event
                elif event["type"] == "mouseReleased":
                    # As far as from the slider to its target, and a little further.
                    assert event["x"] - pressed["x"] >= 225, (pressed, event)
                    assert 745 <= event["x"] <= 757, event
            if moves:
                assert page.frame.websocket_url == "ws://h:1/devtools/page/7"


def test_scrapling_starts_the_preferred_browser() -> None:
    """Scrapling opens Chrome, Brave only without one, and else its own Chromium."""
    with tempfile.TemporaryDirectory() as tmp:
        worker = _write_script(Path(tmp), "fake_scrapling.py", _FAKE_SCRAPLING_WORKER)
        engine = ScraplingEngine(worker_script=worker, python_executable=sys.executable)
        for brave, chrome, expected in (
            ("/opt/brave", True, (None, True)),
            ("/opt/brave", False, ("/opt/brave", False)),
            (None, True, (None, True)),
            (None, False, (None, False)),
        ):
            with (
                mock.patch.object(browsers, "preferred_browser", return_value=brave),
                mock.patch.object(browsers, "has_chrome", return_value=chrome),
                mock.patch.object(scrapling_engine, "has_chrome", return_value=chrome),
            ):
                seen = json.loads(engine.request("GET", "https://a.test/", timeout=20.0).text)
            assert (seen["program"], seen["real_chrome"]) == expected, (brave, chrome, seen)


def test_camoucat_worker_leading_newline() -> None:
    """Camoucat worker writes a leading newline so partial stdout cannot break IPC."""
    fake_stdin = mock.MagicMock()
    fake_stdin.buffer = io.BytesIO(b"{}")
    fake_stdout = io.StringIO("partial line with no newline")
    fake_stderr = io.StringIO()
    sample = {
        "ok": True,
        "status": 200,
        "url": "https://example.test/",
        "headers": {},
        "html": "<html/>",
        "cookies": [],
        "user_agent": "Mozilla/5.0 Firefox/159.0",
    }
    with (
        mock.patch.object(camoucat_worker, "_run", return_value=sample),
        mock.patch.object(camoucat_worker, "sys", mock.MagicMock(
            stdin=fake_stdin, stdout=fake_stdout, stderr=fake_stderr,
        )),
    ):
        code = camoucat_worker.main()
    assert code == 0
    written = fake_stdout.getvalue()
    assert "\nSTEALTHPLEX_RESULT " in written
    lines = [ln for ln in written.splitlines() if ln.startswith("STEALTHPLEX_RESULT ")]
    assert len(lines) == 1
    assert json.loads(lines[0].removeprefix("STEALTHPLEX_RESULT "))["ok"] is True


def test_kill_process_tree_linux() -> None:
    """On Linux the whole group is stopped, with process.kill when that is refused."""
    class _FakeProc:
        def __init__(self, pid: int, returncode: int | None) -> None:
            self.pid = pid
            self.returncode = returncode
            self.killed = False

        def kill(self) -> None:
            self.killed = True

    killpg_calls: list[tuple[int, int]] = []

    def _ok_killpg(pid: int, sig: int) -> None:
        killpg_calls.append((pid, sig))

    def _fail_killpg(_pid: int, _sig: int) -> None:
        raise PermissionError("denied")

    sigkill = getattr(signal, "SIGKILL", 9)
    with (
        mock.patch.object(processes.sys, "platform", "linux"),
        mock.patch.object(processes.signal, "SIGKILL", sigkill, create=True),
    ):
        # 1. Ended leader: children are stopped, the leader itself is left alone
        ended = _FakeProc(1234, 0)
        with mock.patch.object(processes.os, "killpg", _ok_killpg, create=True):
            processes.kill_process_tree(ended)  # type: ignore[arg-type]
        with mock.patch.object(processes.os, "killpg", _fail_killpg, create=True):
            processes.kill_process_tree(ended)  # type: ignore[arg-type]
        assert killpg_calls == [(1234, sigkill)] and not ended.killed
        killpg_calls.clear()

        # 2. Live leader: killpg succeeds
        live = _FakeProc(2345, None)
        with mock.patch.object(processes.os, "killpg", _ok_killpg, create=True):
            processes.kill_process_tree(live)  # type: ignore[arg-type]
        assert killpg_calls == [(2345, sigkill)] and not live.killed

        # 3. Live leader where killpg fails: falls back to process.kill()
        fallback_proc = _FakeProc(3456, None)
        with mock.patch.object(processes.os, "killpg", _fail_killpg, create=True):
            processes.kill_process_tree(fallback_proc)  # type: ignore[arg-type]
        assert fallback_proc.killed


def test_install_status_agrees_with_scrapling_installed() -> None:
    """install.collect_status() and ScraplingEngine.installed() agree on patchright."""
    engine = ScraplingEngine()
    cases = (
        ({"scrapling": object(), "patchright": None}, False),
        ({"scrapling": None, "patchright": object()}, False),
        ({"scrapling": object(), "patchright": object()}, True),
    )
    for specs, expected in cases:
        def _fake_find_spec(name: str, mapping: dict[str, Any] = specs) -> Any:
            return mapping.get(name)

        with (
            mock.patch("StealthPlex.install.find_spec", side_effect=_fake_find_spec),
            mock.patch("StealthPlex.engines.base.find_spec", side_effect=_fake_find_spec),
            mock.patch("StealthPlex.install._metadata.version", return_value="0.3.0"),
        ):
            status_map = {row.engine: row for row in install_mod.collect_status()}
            assert engine.installed() is expected
            assert status_map["scrapling"].installed is expected
            if not expected:
                assert status_map["scrapling"].version is None


def test_solve_flags_all_three_engines() -> None:
    """All three engines accept solve_captcha and solve_cloudflare; False disables solving."""
    combos = (
        (True, True, True),
        (False, True, False),
        (True, False, False),
        (False, False, False),
    )

    with tempfile.TemporaryDirectory() as tmp:
        sc_worker = _write_script(Path(tmp), "fake_sc.py", _FAKE_SCRAPLING_WORKER)
        sc_engine = ScraplingEngine(worker_script=sc_worker, python_executable=sys.executable)
        with mock.patch.dict(os.environ, {"FAKE_SCRAPLING_MODE": "success"}, clear=False):
            for sc, cf, expected in combos:
                resp = sc_engine.request(
                    "GET",
                    "https://www.shop.com/cart",
                    timeout=5.0,
                    solve_captcha=sc,
                    solve_cloudflare=cf,
                )
                assert json.loads(resp.text)["solve_cloudflare"] is expected

        page_worker = _write_script(Path(tmp), "fake_page.py", _FAKE_PAGE_WORKER)
        for engine in (
            SeleniumBaseEngine(worker_script=page_worker),
            CamoucatEngine(worker_script=page_worker, python_executable=sys.executable),
        ):
            for sc, cf, expected in combos:
                resp = engine.request(
                    "GET",
                    "https://www.shop.com/cart",
                    timeout=5.0,
                    solve_captcha=sc,
                    solve_cloudflare=cf,
                )
                assert json.loads(resp.text)["solve"] is expected


def test_seleniumbase_worker_describes_the_page() -> None:
    """The worker returns JSON-safe cookies and hints, and always closes Chrome."""
    class _Cookie:
        name, value, domain, path, secure, expires = "a", "1", ".shop.com", "/", True, -1

    class _FakeSB:
        def __init__(self, url: str) -> None:
            self.url, self.stopped = url, False
            self.driver = self

        def stop(self) -> None:
            self.stopped = True

        def get(self, _url: str) -> None:
            pass

        def evaluate(self, script: str) -> Any:
            if "document.URL" in script:
                return self.url
            if "userAgentData" in script:
                return json.dumps(
                    {
                        "brands": [{"brand": "Chromium", "version": "159"}],
                        "mobile": False,
                        "platform": "Linux",
                    }
                )
            return 200

        def get_page_source(self) -> str:
            return "<html>ok</html>"

        def get_current_url(self) -> str:
            return self.url

        def get_all_cookies(self) -> list[_Cookie]:
            return [_Cookie()]

        def get_user_agent(self) -> str:
            return "Mozilla/5.0 Chrome/159.0.0.0"

    job = {"url": "https://shop.com/", "headless": True, "timeout": 5.0, "solve": False}
    for url, works in (("https://shop.com/", True), ("chrome-error://chromewebdata/", False)):
        sb = _FakeSB(url)
        with (
            mock.patch.object(seleniumbase_worker, "_start_browser", return_value=sb),
            mock.patch.object(seleniumbase_worker, "_prepare"),
            mock.patch.object(seleniumbase_worker, "_STARTED", time.monotonic()),
        ):
            try:
                result = json.loads(json.dumps(seleniumbase_worker._run(job)))
            except RuntimeError as exc:
                assert not works and "could not load" in str(exc)
            else:
                assert works and result["html"] == "<html>ok</html>" and result["status"] == 200
                assert result["cookies"][0]["domain"] == ".shop.com"
                assert result["client_hints"]["sec-ch-ua"] == '"Chromium";v="159"'
        assert sb.stopped, url


def test_browser_time_limits() -> None:
    """The start of a browser counts as its time; only closing it gets a little extra."""
    for module, engine, extra in (
        ("seleniumbase", SeleniumBaseEngine(), processes.STOP_TIME),
        ("camoucat", CamoucatEngine(python_executable=sys.executable), processes.STOP_TIME),
        ("scrapling", ScraplingEngine(python_executable=sys.executable), 0.0),
    ):
        run = mock.Mock(return_value={"ok": False, "error": "stop here"})
        with mock.patch(f"StealthPlex.engines.{module}.engine.run_worker", run):
            try:
                engine.request("GET", "https://example.test/", timeout=20.0)
            except FetchError as exc:
                assert "stop here" in str(exc)
        # What came before the start, such as a virtual screen, is taken off.
        assert 15.0 < run.call_args.args[4] - extra <= 20.0, (module, run.call_args)


_LEAVES_PROCESSES = r"""
import json, os, subprocess, sys, tempfile, time
job = json.loads(sys.stdin.read())
note = job["note"]
# Like a browser, it goes on writing its files until it is stopped.
sleeper = (
    "import os, sys, time\nend = time.time() + 60\nwhile time.time() < end:\n"
    "    try:\n        os.makedirs(sys.argv[1], exist_ok=True)\n"
    "    except OSError:\n        pass\n    time.sleep(0.02)"
)
profile = os.path.join(os.getcwd(), "browser")
if job["middle"] == "gone":
    # The middle process ends at once, so its child has no living parent.
    code = (
        "import subprocess, sys; child = subprocess.Popen([sys.executable, '-c', "
        f"{sleeper!r}, {profile!r}]); open({note!r}, 'w').write(str(child.pid))"
    )
    subprocess.run([sys.executable, "-c", code], check=True)
else:
    # Playwright starts browsers in a session of their own.
    own = job["middle"] == "own session"
    child = subprocess.Popen([sys.executable, "-c", sleeper, profile], start_new_session=own)
    open(note, "w").write(str(child.pid))
with open(os.path.join(tempfile.mkdtemp(), "profile"), "w") as file:
    file.write("x")
open("secret.txt", "w").write("x")
if job["end"] == "result":
    folder = [os.getcwd(), tempfile.gettempdir()]
    print("STEALTHPLEX_RESULT " + json.dumps({"ok": True, "folder": folder}), flush=True)
if job["end"] == "hang":
    time.sleep(60)
os._exit(3 if job["end"] == "crash" else 0)
"""


def test_worker_leaves_nothing_behind() -> None:
    """However a worker ends, no process, file or open output of it stays."""
    with tempfile.TemporaryDirectory() as tmp:
        script = _write_script(Path(tmp), "leaves.py", _LEAVES_PROCESSES)
        before = set(os.listdir("."))
        for end in ("result", "crash", "hang"):
            for middle in ("", "gone", "own session"):
                note = Path(tmp) / f"{end}{middle}"
                folder = tempfile.mkdtemp()
                job = {"note": str(note), "middle": middle, "end": end}
                limit = 3.0 if end == "hang" else 30.0
                start = time.monotonic()
                with mock.patch.object(processes.tempfile, "mkdtemp", return_value=folder):
                    try:
                        result = processes.run_worker("fake", sys.executable, script, job, limit)
                    except FetchError as exc:
                        expected = {"crash": "exit 3", "hang": "timed out after 3 s"}[end]
                        assert expected in str(exc), exc
                    else:
                        assert end == "result"
                        names = [os.path.basename(path) for path in result["folder"]]
                        assert names == [os.path.basename(folder)] * 2, names
                # The child keeps the output of the worker open for a minute.
                assert time.monotonic() - start < 15.0, (end, middle)
                child = int(note.read_text(encoding="utf-8"))
                deadline = time.monotonic() + 3.0
                while _pid_alive(child) and not _is_zombie(child):
                    assert time.monotonic() < deadline, f"{end} {middle}: {child} still runs"
                    time.sleep(0.05)
                assert not os.path.exists(folder), (end, middle)
        assert set(os.listdir(".")) == before


def test_worker_gets_a_large_job_late() -> None:
    """A worker that starts slowly still gets all of a job larger than a pipe holds."""
    with tempfile.TemporaryDirectory() as tmp:
        code = (
            "import json, sys, time\n"
            "time.sleep(1)\n"
            "size = len(json.loads(sys.stdin.buffer.read())['text'])\n"
            "print('STEALTHPLEX_RESULT ' + json.dumps({'size': size}))\n"
        )
        script = _write_script(Path(tmp), "slow.py", code)
        job = {"text": "x" * 1_000_000}
        assert processes.run_worker("fake", sys.executable, script, job, 20.0) == {
            "size": 1_000_000
        }
        # One that never reads its job must not hold up the caller.
        script = _write_script(Path(tmp), "stuck.py", "import time; time.sleep(60)")
        start = time.monotonic()
        try:
            processes.run_worker("fake", sys.executable, script, job, 1.0)
        except FetchError as exc:
            assert "timed out after 1 s" in str(exc), exc
        else:
            raise AssertionError("a worker that never answers must time out")
        assert time.monotonic() - start < 8.0


def test_interrupted_worker_is_stopped() -> None:
    """Ctrl+C at any moment after the start leaves no process and no folder."""
    started: list[subprocess.Popen[bytes]] = []

    class _Popen(subprocess.Popen):  # type: ignore[type-arg]
        interrupts = True

        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            if "sleeper.py" in str(self.args):
                started.append(self)

        def wait(self, timeout: float | None = None) -> int:
            if type(self).interrupts:
                type(self).interrupts = False
                raise KeyboardInterrupt
            return super().wait(timeout)

    moments: list[Any] = [mock.patch.object(processes.sys, "platform", sys.platform)]
    if sys.platform == "win32":
        moments.append(
            mock.patch.object(processes._WindowsJob, "start", side_effect=KeyboardInterrupt)
        )
    with tempfile.TemporaryDirectory() as tmp:
        script = _write_script(Path(tmp), "sleeper.py", "import time; time.sleep(60)")
        for moment in moments:
            folder = tempfile.mkdtemp()
            _Popen.interrupts = len(started) == 0
            with (
                moment,
                mock.patch.object(processes.tempfile, "mkdtemp", return_value=folder),
                mock.patch.object(processes.subprocess, "Popen", _Popen),
            ):
                try:
                    processes.run_worker("fake", sys.executable, script, {}, 20.0)
                except KeyboardInterrupt:
                    pass
                else:
                    raise AssertionError("Ctrl+C must reach the caller")
            assert started[-1].returncode is not None, "the worker was not collected"
            assert not _pid_alive(started[-1].pid) and not os.path.exists(folder)
    assert len(started) == len(moments)


def test_worker_with_relative_paths() -> None:
    """Relative paths of the caller still work, though the worker runs elsewhere."""
    here = os.getcwd()
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / "libs").mkdir()
        _write_script(Path(tmp) / "libs", "sp_local_module.py", "VALUE = 7\n")
        code = (
            "import json, sp_local_module\n"
            "print('STEALTHPLEX_RESULT ' + json.dumps({'value': sp_local_module.VALUE}))\n"
        )
        _write_script(Path(tmp), "relative.py", code)
        os.chdir(tmp)
        try:
            env = {**os.environ, "PYTHONPATH": "libs"}
            script = Path("relative.py")
            result = processes.run_worker("fake", sys.executable, script, {}, 20.0, env=env)
        finally:
            os.chdir(here)
        assert result == {"value": 7}


def _is_zombie(pid: int) -> bool:
    """True on Linux for an ended process nobody has asked about yet."""
    try:
        return Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").split()[2] == "Z"
    except OSError:
        return False


def main() -> None:
    """Run every check in this file, without asking where this computer is."""
    with mock.patch.object(clock, "_ask", side_effect=OSError("offline")):
        for name, check in list(globals().items()):
            if name.startswith("test_") and callable(check):
                check()
                print(f"ok {name}")
    print("Browser checks passed.")


if __name__ == "__main__":
    main()
