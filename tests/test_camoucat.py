"""Offline tests for Camoucat engine, worker IPC, and installer CLI."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from unittest import mock

import StealthPlex.__main__ as cli_main
import StealthPlex.install as install_mod
from StealthPlex.cookies import browser_cookies
from StealthPlex.engines.camoucat import CamoucatEngine, CamoucatProxy
from StealthPlex.engines.camoucat.engine import (
    camoucat_marker_path,
    is_valid_camoucat_version,
    managed_camoucat_python,
)
from StealthPlex.exceptions import FetchError
from StealthPlex.identity import Cookie, Identity
from StealthPlex.network import redact

_FAKE_WORKER_CODE = r"""
import json
import os
import subprocess
import sys
import time

mode = os.environ.get("FAKE_WORKER_MODE", "success")
pid_file = os.environ.get("FAKE_CHILD_PID_FILE", "")
raw = sys.stdin.read()
job = json.loads(raw)

# Ensure secrets never appear in process argv
for arg in sys.argv:
    if "S3cr3t" in arg or "proxy.test" in arg:
        sys.stderr.write(f"LEAKED_IN_ARGV:{arg}\n")
        sys.exit(99)

if mode == "success":
    print("noisy stdout log that must be ignored")
    sys.stderr.write("diagnostic stderr line\n")
    result = {
        "ok": True,
        "status": 200,
        "url": job["url"] + "#done",
        "headers": {"content-type": "text/html; charset=utf-8", "x-seen": "1"},
        "html": (
            f"<html><body>ok:{job['url']}"
            f"|h={job.get('headers')}|p={bool(job.get('proxy'))}</body></html>"
        ),
        "cookies": [
            {
                "name": "cf_clearance",
                "value": "tok123",
                "domain": ".example.test",
                "path": "/",
                "secure": True,
                "expires": 1999999999.0,
            },
            {
                "name": "sid",
                "value": "abc",
                "domain": "example.test",
                "path": "/app",
                "secure": False,
                "expires": None,
            },
        ],
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0",
        "error": None,
    }
    print("STEALTHPLEX_RESULT " + json.dumps(result))
    sys.exit(0)

if mode == "challenge_stuck":
    result = {
        "ok": True,
        "status": 403,
        "url": job["url"],
        "headers": {"cf-mitigated": "challenge", "content-type": "text/html"},
        "html": (
            "<html><title>Just a moment...</title>"
            "<script>window._cf_chl_opt={};</script></html>"
        ),
        "cookies": [],
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0",
        "error": None,
    }
    print("STEALTHPLEX_RESULT " + json.dumps(result))
    sys.exit(0)

if mode == "error_with_secret":
    proxy_str = str(job.get("proxy") or "")
    result = {
        "ok": False,
        "status": 0,
        "url": job["url"],
        "headers": {},
        "html": "",
        "cookies": [],
        "user_agent": "",
        "error": f"proxy auth failed for {proxy_str} (decoded S3cr3t!Pass)",
    }
    print("STEALTHPLEX_RESULT " + json.dumps(result))
    sys.exit(1)

if mode == "crash":
    proxy_str = str(job.get("proxy") or "")
    sys.stderr.write(f"Traceback: boom via {proxy_str} / S3cr3t!Pass\n")
    sys.exit(2)

if mode == "broken_json":
    print("STEALTHPLEX_RESULT {not valid json")
    sys.exit(0)

if mode == "missing_prefix":
    print("random output without result line")
    sys.exit(0)

if mode == "hang_with_child":
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    if pid_file:
        with open(pid_file, "w", encoding="utf-8") as fh:
            fh.write(str(child.pid))
    time.sleep(60)
"""


def _write_fake_worker(tmp_dir: Path) -> Path:
    """Create the temporary fake worker script and return its path."""
    path = tmp_dir / "fake_worker.py"
    path.write_text(_FAKE_WORKER_CODE, encoding="utf-8")
    return path


def _pid_alive(pid: int) -> bool:
    """Return True if process with pid is still running."""
    if sys.platform == "win32":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong()
            if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return exit_code.value == 259  # STILL_ACTIVE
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


def test_version_rule_and_marker() -> None:
    """Versions below 0.5 (including 0.0.0) count as not installed."""
    assert not is_valid_camoucat_version("0.0.0")
    assert not is_valid_camoucat_version("0.4.9")
    assert not is_valid_camoucat_version("0.4.99")
    assert not is_valid_camoucat_version("")
    assert not is_valid_camoucat_version(None)
    assert is_valid_camoucat_version("0.5.0")
    assert is_valid_camoucat_version("0.5.13")
    assert is_valid_camoucat_version("1.0.0")

    with tempfile.TemporaryDirectory() as tmp:
        env_patch = {"STEALTHPLEX_HOME": tmp}
        with (
            mock.patch.dict(os.environ, env_patch, clear=False),
            mock.patch(
                "StealthPlex.engines.camoucat.engine.current_env_camoucat_version",
                return_value=None,
            ),
        ):
            engine = CamoucatEngine()
            assert engine.id == "camoucat"
            assert engine.kind == "browser"
            assert not engine.installed()

            py_path = managed_camoucat_python()
            py_path.parent.mkdir(parents=True, exist_ok=True)
            py_path.write_text("", encoding="utf-8")
            assert not engine.installed()

            marker = camoucat_marker_path()
            marker.write_text(json.dumps({"version": "0.0.0"}), encoding="utf-8")
            assert not engine.installed()

            marker.write_text(json.dumps({"version": "0.5.13"}), encoding="utf-8")
            assert engine.installed()

    # Placeholder 0.0.0 in current environment must also fail CamoucatProxy
    with mock.patch("importlib.metadata.version", return_value="0.0.0"):
        try:
            CamoucatProxy()
        except ImportError as exc:
            assert "placeholder" in str(exc) or "0.0.0" in str(exc)
        else:
            raise AssertionError("CamoucatProxy must reject placeholder 0.0.0")


def test_disk_space_check_and_install_guard() -> None:
    """Disk check stops install cleanly before download when space is low."""
    class _Usage:
        def __init__(self, free: int) -> None:
            self.free = free

    with tempfile.TemporaryDirectory() as tmp:
        nested = Path(tmp) / "does" / "not" / "exist"
        ok, free_b, req_b = install_mod.check_disk_space(
            nested,
            usage_fn=lambda _p: _Usage(10_000_000_000),
        )
        assert ok and free_b == 10_000_000_000 and req_b == install_mod.CAMOUCAT_REQUIRED_BYTES

        ok_low, free_low, _ = install_mod.check_disk_space(
            nested,
            usage_fn=lambda _p: _Usage(2_000_000_000),
        )
        assert not ok_low and free_low == 2_000_000_000

        called = False

        def _should_not_run(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            nonlocal called
            called = True
            return subprocess.CompletedProcess([], 0, "", "")

        buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"STEALTHPLEX_HOME": tmp}, clear=False),
            contextlib.redirect_stdout(buf),
        ):
            code = install_mod.install_camoucat(
                usage_fn=lambda _p: _Usage(1_500_000_000),
                run_fn=_should_not_run,
            )
        out = buf.getvalue()
        assert code == 1
        assert not called
        assert "download" in out.lower()
        assert "insufficient disk space" in out.lower()


def test_method_restriction() -> None:
    """Only GET and HEAD are supported by CamoucatEngine."""
    engine = CamoucatEngine(python_executable=sys.executable)
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        try:
            engine.request(method, "https://example.test/")
        except NotImplementedError:
            pass
        else:
            raise AssertionError(f"{method} should raise NotImplementedError")


def test_worker_success() -> None:
    """Worker success maps status, headers, HTML, Identity, and Cookie list."""
    with tempfile.TemporaryDirectory() as tmp:
        worker = _write_fake_worker(Path(tmp))
        engine = CamoucatEngine(worker_script=worker, python_executable=sys.executable)
        in_cookies = (
            Cookie(
                name="session",
                value="v1",
                domain=".example.test",
                path="/",
                secure=True,
                expires=1999999999.0,
            ),
        )
        with mock.patch.dict(os.environ, {"FAKE_WORKER_MODE": "success"}, clear=False):
            resp = engine.request(
                "GET",
                "https://example.test/items",
                cookies={"extra": "2"},
                params={"page": "3"},
                timeout=5.0,
                proxy="http://user:S3cr3t%21Pass@proxy.test:8080",
                headless=True,
                cookie_list=in_cookies,
            )
        assert resp.status_code == 200
        assert resp.url == "https://example.test/items?page=3#done"
        assert resp.headers["x-seen"] == "1"
        assert "ok:https://example.test/items?page=3" in resp.text
        assert resp.engine == "camoucat"
        assert resp.attempts == ("camoucat",)
        assert isinstance(resp.identity, Identity)
        assert "Firefox/159.0" in resp.identity.user_agent
        assert resp.identity.family == "firefox"
        assert resp.cookies == {"cf_clearance": "tok123"}
        assert len(resp.cookie_list) == 2
        c0, c1 = resp.cookie_list
        assert c0.name == "cf_clearance" and not c0.host_only and c0.secure
        assert c1.name == "sid" and c1.host_only and c1.path == "/app" and c1.expires is None


def test_worker_persistent_challenge() -> None:
    """A challenge page that never clears returns status 403 and HTML cleanly."""
    with tempfile.TemporaryDirectory() as tmp:
        worker = _write_fake_worker(Path(tmp))
        engine = CamoucatEngine(worker_script=worker, python_executable=sys.executable)
        with mock.patch.dict(os.environ, {"FAKE_WORKER_MODE": "challenge_stuck"}, clear=False):
            resp = engine.request("GET", "https://protected.test/", timeout=5.0)
        assert resp.status_code == 403
        assert "_cf_chl_opt" in resp.text
        assert resp.headers.get("cf-mitigated") == "challenge"
        assert resp.identity is not None


def test_worker_crash_broken_output_and_secret_redaction() -> None:
    """Crash, structured error, and broken output raise FetchError without secrets."""
    secret_raw = "S3cr3t!Pass"
    secret_enc = "S3cr3t%21Pass"
    proxy = f"http://alice:{secret_enc}@proxy.test:8080"

    assert secret_raw not in redact(f"err {secret_raw} {secret_enc} {proxy}", proxy)
    assert secret_enc not in redact(f"err {secret_raw} {secret_enc} {proxy}", proxy)

    with tempfile.TemporaryDirectory() as tmp:
        worker = _write_fake_worker(Path(tmp))
        engine = CamoucatEngine(worker_script=worker, python_executable=sys.executable)

        for mode in ("error_with_secret", "crash", "broken_json", "missing_prefix"):
            with mock.patch.dict(os.environ, {"FAKE_WORKER_MODE": mode}, clear=False):
                try:
                    engine.request("GET", "https://example.test/", proxy=proxy, timeout=5.0)
                except FetchError as exc:
                    msg = str(exc)
                    assert secret_raw not in msg, f"raw secret leaked in {mode}: {msg}"
                    assert secret_enc not in msg, f"encoded secret leaked in {mode}: {msg}"
                else:
                    raise AssertionError(f"mode={mode} should have raised FetchError")


def test_worker_timeout_kills_process_tree() -> None:
    """On timeout, CamoucatEngine kills the worker and its child processes."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        worker = _write_fake_worker(tmp_path)
        pid_file = tmp_path / "child.pid"
        engine = CamoucatEngine(
            worker_script=worker,
            python_executable=sys.executable,
            stop_time=0.4,
        )
        proxy = "http://alice:S3cr3t%21Pass@proxy.test:8080"
        env = {
            "FAKE_WORKER_MODE": "hang_with_child",
            "FAKE_CHILD_PID_FILE": str(pid_file),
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
                raise AssertionError("hanging worker should raise FetchError on timeout")
        elapsed = time.monotonic() - start
        assert elapsed < 8.0, f"timeout took too long: {elapsed:.2f}s"

        # Wait briefly for OS process table cleanup and verify child process is dead
        assert pid_file.is_file(), "fake worker did not spawn child process before timeout"
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline and _pid_alive(child_pid):
            time.sleep(0.05)
        assert not _pid_alive(child_pid), f"child process {child_pid} survived timeout kill"


def test_cli_status_and_invalid_target() -> None:
    """CLI status prints one line per engine and the browsers; unknown target exits 1."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = cli_main.main(["status"])
    assert code == 0
    lines = [line for line in buf.getvalue().splitlines() if line.strip()]
    assert len(lines) == 7 and lines[-1].startswith("browsers ")
    assert any(
        "camoucat" in line and "python -m StealthPlex install camoucat" in line
        for line in lines
    )
    assert any("scrapling" in line and "install scrapling" in line for line in lines)

    err_buf = io.StringIO()
    with contextlib.redirect_stdout(err_buf):
        bad_code = cli_main.main(["install", "nonexistent"])
    assert bad_code == 1
    assert "unknown install target" in err_buf.getvalue().lower()


def test_install_camoucat_uv_venv_and_marker() -> None:
    """Camoucat install uses uv or venv+pip and writes marker only after fetch."""
    class _Usage:
        free = 20_000_000_000

    with tempfile.TemporaryDirectory() as tmp:
        calls: list[list[str]] = []

        def _fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            if "venv" in cmd:
                py_path = managed_camoucat_python()
                py_path.parent.mkdir(parents=True, exist_ok=True)
                py_path.write_text("", encoding="utf-8")
            if "-c" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "0.5.13\n", "")
            if "fetch" in cmd:
                return subprocess.CompletedProcess(cmd, 1, "", "network error")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"STEALTHPLEX_HOME": tmp}, clear=False),
            contextlib.redirect_stdout(buf),
        ):
            code = install_mod.install_camoucat(
                usage_fn=lambda _p: _Usage(),
                run_fn=_fake_run,
                which_fn=lambda _n: "uv",
            )
        assert code == 1
        assert not camoucat_marker_path(Path(tmp) / "envs" / "camoucat").exists()
        assert any(c[:2] == ["uv", "venv"] for c in calls)
        assert any(c[:3] == ["uv", "pip", "install"] for c in calls)

        calls.clear()

        def _fake_run_ok(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            calls.append(list(cmd))
            if "-c" in cmd:
                return subprocess.CompletedProcess(cmd, 0, "0.5.13\n", "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        buf2 = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"STEALTHPLEX_HOME": tmp}, clear=False),
            contextlib.redirect_stdout(buf2),
        ):
            code2 = install_mod.install_camoucat(
                usage_fn=lambda _p: _Usage(),
                run_fn=_fake_run_ok,
                which_fn=lambda _n: None,
            )
        assert code2 == 0
        marker = camoucat_marker_path(Path(tmp) / "envs" / "camoucat")
        assert marker.is_file()
        assert json.loads(marker.read_text(encoding="utf-8"))["version"] == "0.5.13"
        assert any(c[1:4] == ["-m", "pip", "install"] for c in calls)
        assert any(c[1:4] == ["-m", "camoucat", "fetch"] for c in calls)


def test_install_scrapling_sets_skip_gc() -> None:
    """Scrapling install sets PLAYWRIGHT_SKIP_BROWSER_GC=1 and prints Linux deps."""
    seen_cmd: list[str] = []
    seen_env: dict[str, str] = {}

    def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen_cmd.extend(cmd)
        seen_env.update(kwargs.get("env") or {})
        return subprocess.CompletedProcess(cmd, 0, "", "")

    buf = io.StringIO()
    with (
        mock.patch("StealthPlex.install.find_spec", return_value=object()),
        contextlib.redirect_stdout(buf),
    ):
        code = install_mod.install_scrapling(run_fn=_fake_run, platform_name="linux")
    assert code == 0
    assert seen_cmd[1:] == ["-m", "patchright", "install", "chromium"]
    assert seen_env.get("PLAYWRIGHT_SKIP_BROWSER_GC") == "1"
    out = buf.getvalue()
    assert "install-deps chromium" in out
    assert "sudo" not in seen_cmd


def test_worker_helpers_standalone() -> None:
    """Worker parses proxies/cookies and imports only stdlib (never StealthPlex)."""
    import ast
    import importlib.util

    worker_path = Path("StealthPlex/engines/camoucat/worker.py")
    tree = ast.parse(worker_path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("StealthPlex")
        elif isinstance(node, ast.ImportFrom):
            assert not (node.module or "").startswith("StealthPlex")

    spec = importlib.util.spec_from_file_location("_camoucat_worker_test", worker_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod._proxy_options("socks5://alice:p%40ss@proxy.test:1080") == {
        "server": "socks5://proxy.test:1080",
        "username": "alice",
        "password": "p@ss",
    }
    assert mod._proxy_options("proxy.test:80") == {"server": "http://proxy.test:80"}


class _FakePage:
    """Page that shows a challenge until its checkbox was clicked."""

    def __init__(self, *, passes: bool) -> None:
        """Remember whether a click passes the challenge."""
        self.passes, self.clicks = passes, []
        self.mouse, self.frames = self, [self]
        self.url = "https://challenges.cloudflare.com/turnstile"

    def content(self) -> str:
        """Return the challenge page, or the real one after the click."""
        return "real page" if self.passes and self.clicks else "window._cf_chl_opt = {}"

    def evaluate(self, _script: str) -> float:
        """Return when the open document started."""
        return 100.5

    def wait_for_load_state(self, *_args: Any, **_kwargs: Any) -> None:
        """Do nothing; the page is always loaded."""

    def wait_for_timeout(self, milliseconds: float) -> None:
        """Wait like a real page."""
        time.sleep(milliseconds / 1000)

    def frame_element(self) -> _FakePage:
        """Return the element that holds the checkbox."""
        return self

    def bounding_box(self) -> dict[str, float]:
        """Return where the checkbox is."""
        return {"x": 100.0, "y": 200.0, "width": 300.0, "height": 65.0}

    def click(self, x: float, y: float, **_kwargs: Any) -> None:
        """Remember the click."""
        self.clicks.append((x, y))


def test_worker_waits_for_the_challenge() -> None:
    """The worker clicks the checkbox, and gives up when time is up."""
    from StealthPlex.engines.camoucat import worker

    page = _FakePage(passes=True)
    assert worker._wait_for_page(page, time.monotonic() + 10, True) == "real page"
    x, y = page.clicks[0]
    assert 124 <= x <= 132 and 228 <= y <= 237
    stuck = _FakePage(passes=False)
    assert "_cf_chl_opt" in worker._wait_for_page(stuck, time.monotonic() + 1, False)
    assert not stuck.clicks


def test_worker_never_returns_half_a_page() -> None:
    """A page that was replaced while its source was read is read again."""
    from StealthPlex.engines.camoucat import worker

    page = _FakePage(passes=True)
    documents, sources = [100.5, 200.5, 0, 0, 200.5, 200.5], ["half", "loading", "whole page"]
    page.evaluate = lambda _script: documents.pop(0)
    page.content = lambda: sources.pop(0)
    assert worker._wait_for_page(page, time.monotonic() + 10, True) == "whole page"


def test_job_cookies_keep_their_scope() -> None:
    """Wide cookies keep the leading dot, host cookies stay on their host."""
    wide = Cookie("a", "1", "example.test", "/", True, None, False)
    jobs = browser_cookies("https://www.example.test/", {"b": "2"}, (wide,))
    assert [c["domain"] for c in jobs] == [".example.test", "www.example.test"]


def main() -> None:
    """Run every check in this file."""
    for name, check in list(globals().items()):
        if name.startswith("test_") and callable(check):
            check()
            print(f"ok {name}")
    print("Camoucat checks passed.")


if __name__ == "__main__":
    main()
