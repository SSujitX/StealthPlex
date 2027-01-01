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
from pathlib import Path
from typing import Any
from unittest import mock

import StealthPlex.browsers as browsers
import StealthPlex.install as install_mod
import StealthPlex.processes as processes
from StealthPlex.engines.camoucat import CamoucatEngine
from StealthPlex.engines.camoucat import worker as camoucat_worker
from StealthPlex.engines.scrapling import ScraplingEngine, response_from_scrapling
from StealthPlex.engines.scrapling import worker as scrapling_worker
from StealthPlex.engines.seleniumbase.engine import (
    SeleniumBaseEngine,
    _proxy_options,
    _wait_for_page,
)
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

_FAKE_CAMOUCAT_WORKER = r"""
import json
import os
import sys

job = json.loads(sys.stdin.read())
final_url = os.environ.get("FAKE_CAMOUCAT_FINAL_URL", job["url"])
result = {
    "ok": True,
    "status": 200,
    "url": final_url,
    "headers": {"content-type": "text/html"},
    "html": json.dumps({"solve": job["solve"]}),
    "cookies": [
        {"name": "wide", "value": "1", "domain": ".shop.com", "path": "/", "secure": True},
        {"name": "exact", "value": "2", "domain": "www.shop.com", "path": "/cart"},
        {"name": "parent_only", "value": "3", "domain": "shop.com", "path": "/"},
        {"name": "wrong_path", "value": "4", "domain": ".shop.com", "path": "/admin"},
        {"name": "other", "value": "5", "domain": ".other.com", "path": "/"},
    ],
    "user_agent": "Mozilla/5.0 Firefox/159.0",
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
            start_time=2.0,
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
            start_time=0.1,
        )
        proxy = "http://alice:S3cr3t%21Pass@proxy.test:8080"
        env = {
            "FAKE_SCRAPLING_MODE": "hang_with_child",
            "FAKE_SCRAPLING_CHILD_PID_FILE": str(pid_file),
        }
        start = time.monotonic()
        with mock.patch.dict(os.environ, env, clear=False):
            try:
                engine.request("GET", "https://slow.test/", proxy=proxy, timeout=0.6)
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
    class _FakeSB:
        def __init__(self, current_url: str) -> None:
            self._url = current_url

        def evaluate(self, script: str) -> Any:
            if "document.URL" in script:
                return self._url
            if "userAgentData" in script:
                return "null"
            return 200

        def get_current_url(self) -> str:
            return self._url

        def get_all_cookies(self) -> list[dict[str, Any]]:
            return raw_cookies

        def get_user_agent(self) -> str:
            return "Mozilla/5.0 Chrome/159.0.0.0"

    sb_engine = SeleniumBaseEngine()
    evil_resp = sb_engine._response(_FakeSB("https://evilshop.com/cart"), "<html/>", "")
    assert evil_resp.cookies == {}, f"evilshop.com leaked cookies: {evil_resp.cookies}"
    assert len(evil_resp.cookie_list) == 5

    shop_resp = sb_engine._response(_FakeSB("https://www.shop.com/cart"), "<html/>", "")
    assert shop_resp.cookies == {"wide": "1", "exact": "2"}
    assert len(shop_resp.cookie_list) == 5

    http_resp = sb_engine._response(_FakeSB("http://www.shop.com/cart"), "<html/>", "")
    assert http_resp.cookies == {"exact": "2"}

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
        worker = _write_script(Path(tmp), "fake_camoucat.py", _FAKE_CAMOUCAT_WORKER)
        cam_engine = CamoucatEngine(worker_script=worker, python_executable=sys.executable)
        with mock.patch.dict(
            os.environ,
            {"FAKE_CAMOUCAT_FINAL_URL": "https://www.shop.com/cart"},
            clear=False,
        ):
            cam_resp = cam_engine.request("GET", "https://www.shop.com/cart", timeout=5.0)
        assert cam_resp.cookies == {"wide": "1", "exact": "2"}
        assert len(cam_resp.cookie_list) == 5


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


def test_virtual_display_pipes_marker_restore_and_kill() -> None:
    """virtual_display closes pipes, keeps without_display True, restores DISPLAY, kills Xvfb."""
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

    # 2. Marker keeps without_display() True, restores previous DISPLAY, kills hung Xvfb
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
    other_thread_seen: list[bool] = []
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
                with browsers.virtual_display() as visible:
                    assert visible is True
                    assert os.environ.get("DISPLAY") == ":77"
                    assert browsers.without_display() is True
                    t = threading.Thread(
                        target=lambda: other_thread_seen.append(browsers.without_display())
                    )
                    t.start()
                    t.join()
                    raise RuntimeError("body boom")
            except RuntimeError as exc:
                assert str(exc) == "body boom"
            else:
                raise AssertionError("with body exception must not be hidden")
        assert other_thread_seen == [True]
        assert stubborn.terminated and stubborn.killed
        assert os.environ.get("DISPLAY") == ""
        assert browsers._OWN_DISPLAY is None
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
            with browsers.virtual_display() as visible:
                assert visible is False
                assert "DISPLAY" not in os.environ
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
    """_wait_for_page rejects None/loading and accepts only interactive or complete."""
    class _FakeSB:
        def __init__(self, states: list[Any]) -> None:
            self._states = list(states)
            self.calls = 0

        def evaluate(self, _script: str) -> Any:
            self.calls += 1
            return self._states.pop(0) if self._states else "complete"

        def get_page_source(self) -> str:
            return "<html>ok</html>"

        def solve_captcha(self) -> None:
            pass

    with mock.patch("StealthPlex.engines.seleniumbase.engine.time.sleep"):
        sb_interactive = _FakeSB([None, "loading", "uninitialized", "interactive"])
        assert _wait_for_page(sb_interactive, 5.0, solve=False) == "<html>ok</html>"
        assert sb_interactive.calls == 4

        sb_complete = _FakeSB([None, "complete"])
        assert _wait_for_page(sb_complete, 5.0, solve=False) == "<html>ok</html>"
        assert sb_complete.calls == 2

        sb_stuck_none = _FakeSB([None, None, None, None])
        sb_stuck_none.evaluate = lambda _s: None  # type: ignore[method-assign]
        start = time.monotonic()
        _wait_for_page(sb_stuck_none, 0.15, solve=False)
        assert time.monotonic() - start >= 0.12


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


def test_crashed_worker_leaves_no_child_linux() -> None:
    """A browser that outlives its crashed worker is stopped as well."""
    if sys.platform == "win32":
        print("  skipped test_crashed_worker_leaves_no_child_linux: needs process groups")
        return
    with tempfile.TemporaryDirectory() as folder:
        note = Path(folder) / "child"
        script = Path(folder) / "crash.py"
        script.write_text(
            "import os, subprocess, sys\n"
            "quiet = subprocess.DEVNULL\n"
            "child = subprocess.Popen(['sleep', '60'], stdout=quiet, stderr=quiet)\n"
            f"open({str(note)!r}, 'w').write(str(child.pid))\n"
            "os._exit(3)\n",
            encoding="utf-8",
        )
        try:
            processes.run_worker("fake", sys.executable, script, {}, 10.0)
        except FetchError as exc:
            assert "exit 3" in str(exc), exc
        else:
            raise AssertionError("a crash must raise")
        state = Path(f"/proc/{note.read_text()}/stat")
        deadline = time.monotonic() + 3.0
        while state.exists() and state.read_text().split()[2] != "Z":
            assert time.monotonic() < deadline, "the child is still running"
            time.sleep(0.05)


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

    # 1. SeleniumBase
    class _FakeSB:
        class _Driver:
            def stop(self) -> None:
                pass

        driver = _Driver()

        def get(self, _url: str) -> None:
            pass

        def evaluate(self, script: str) -> Any:
            if "document.URL" in script:
                return "https://example.test/"
            return "null" if "userAgentData" in script else 200

        def get_current_url(self) -> str:
            return "https://example.test/"

        def get_all_cookies(self) -> list[dict[str, Any]]:
            return []

        def get_user_agent(self) -> str:
            return "Mozilla/5.0 Chrome/159.0.0.0"

    sb_seen: list[bool] = []

    def _capture_wait(_sb: Any, _secs: float, *, solve: bool) -> str:
        sb_seen.append(solve)
        return "<html>ok</html>"

    sb_engine = SeleniumBaseEngine()
    sb_mod = "StealthPlex.engines.seleniumbase.engine"
    with (
        mock.patch(f"{sb_mod}._start_browser", return_value=_FakeSB()),
        mock.patch(f"{sb_mod}._refuse_downloads"),
        mock.patch(f"{sb_mod}._set_cookies"),
        mock.patch(f"{sb_mod}._wait_for_page", side_effect=_capture_wait),
    ):
        for sc, cf, expected in combos:
            sb_engine.request(
                "GET", "https://example.test/", solve_captcha=sc, solve_cloudflare=cf
            )
            assert sb_seen[-1] is expected

    # 2. Scrapling & 3. Camoucat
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

        cam_worker = _write_script(Path(tmp), "fake_cam.py", _FAKE_CAMOUCAT_WORKER)
        cam_engine = CamoucatEngine(worker_script=cam_worker, python_executable=sys.executable)
        for sc, cf, expected in combos:
            resp = cam_engine.request(
                "GET",
                "https://www.shop.com/cart",
                timeout=5.0,
                solve_captcha=sc,
                solve_cloudflare=cf,
            )
            assert json.loads(resp.text)["solve"] is expected


def main() -> None:
    """Run all offline browser layer tests."""
    tests = (
        test_scrapling_worker_success_display_and_identity,
        test_scrapling_worker_timeout_kills_process_tree,
        test_scrapling_worker_missing_browser_and_secret_redaction,
        test_scrapling_worker_helpers_and_newline,
        test_cookie_filtering_all_three_engines,
        test_seleniumbase_proxy_formats_and_errors,
        test_virtual_display_pipes_marker_restore_and_kill,
        test_read_display_number_timeout_linux,
        test_seleniumbase_wait_for_page_ready_state,
        test_camoucat_worker_leading_newline,
        test_crashed_worker_leaves_no_child_linux,
        test_kill_process_tree_linux,
        test_install_status_agrees_with_scrapling_installed,
        test_solve_flags_all_three_engines,
    )
    for test in tests:
        test()
        print(f"ok {test.__name__}")
    print("Browser checks passed.")


if __name__ == "__main__":
    main()
