"""Offline tests for StealthPlex.progress and StealthPlex.provision."""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from unittest import mock

import StealthPlex.provision as provision
from StealthPlex.exceptions import BrowserUnavailable, EngineUnavailable, FetchError
from StealthPlex.processes import STOP
from StealthPlex.progress import Messages

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def _make_zip_bytes(
    entries: dict[str, bytes],
    *,
    modes: dict[str, int] | None = None,
) -> bytes:
    """Build an in-memory ZIP archive with optional POSIX mode bits."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            info = zipfile.ZipInfo(name)
            if modes and name in modes:
                info.create_system = 3
                info.external_attr = modes[name] << 16
            zf.writestr(info, data)
    return buf.getvalue()


def _valid_brave_zip(version: str, *, payload_size: int = 32_768) -> tuple[str, bytes, str]:
    """Create a fake platform-appropriate Brave ZIP, returning (asset, bytes, sha256)."""
    spec = provision._platform_spec()
    asset = spec.asset_name(version)
    body = f"FAKE-BRAVE-{version}-".encode("ascii") + (b"B" * payload_size)
    data = _make_zip_bytes(
        {
            spec.program_relpath: body,
            "resources.pak": b"pak-data",
        },
        modes={
            spec.program_relpath: 0o100755,
            "resources.pak": 0o100644,
        },
    )
    digest = hashlib.sha256(data).hexdigest()
    return asset, data, digest


class _ReleaseFixture:
    """Configurable local HTTP server mimicking Brave GitHub releases."""

    def __init__(self) -> None:
        """Initialize empty release state and counters."""
        self.latest_tag: str = "v1.101.68"
        self.releases_html: str = ""
        self.assets: dict[tuple[str, str], bytes] = {}
        self.sha_overrides: dict[tuple[str, str], str] = {}
        self.cut_first_download_at: int | None = None
        self.stall_seconds: float = 0.0
        self.first_statuses: list[int] = []
        self.download_delay: float = 0.0
        self.download_requests: int = 0
        self.range_requests: int = 0
        self.lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def add_release(self, version: str, asset: str, data: bytes, sha256: str) -> None:
        """Register one version's ZIP and .sha256 file."""
        tag = f"v{version}"
        self.assets[(tag, asset)] = data
        self.sha_overrides[(tag, asset)] = f"{sha256}  {asset}\n"

    @property
    def base_url(self) -> str:
        """Return base releases URL on the local ephemeral port."""
        assert self._server is not None
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}/releases"

    def start(self) -> None:
        """Start the local HTTP server in a daemon thread."""
        fixture = self

        class _Handler(BaseHTTPRequestHandler):
            """Serve release redirects, checksums, and range-capable ZIP streams."""

            protocol_version = "HTTP/1.1"

            def log_message(self, _fmt: str, *_args: Any) -> None:
                """Silence default HTTP request logging during tests."""
                return

            def do_GET(self) -> None:
                """Handle release metadata and ZIP download requests."""
                path = self.path.split("?", 1)[0]
                if path == "/releases/latest":
                    self.send_response(302)
                    self.send_header("Location", f"{fixture.base_url}/tag/{fixture.latest_tag}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                if path in ("/releases", "/releases/"):
                    body = fixture.releases_html.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                prefix = "/releases/download/"
                if not path.startswith(prefix):
                    self.send_error(404)
                    return
                rest = path[len(prefix) :]
                tag, _, filename = rest.partition("/")
                if filename.endswith(".sha256"):
                    asset = filename.removesuffix(".sha256")
                    text = fixture.sha_overrides.get((tag, asset))
                    if text is None:
                        self.send_error(404)
                        return
                    body = text.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                data = fixture.assets.get((tag, filename))
                if data is None:
                    self.send_error(404)
                    return

                with fixture.lock:
                    fixture.download_requests += 1
                    call_num = fixture.download_requests
                    range_header = self.headers.get("Range")
                    if range_header:
                        fixture.range_requests += 1

                if fixture.first_statuses:
                    self.send_error(fixture.first_statuses.pop(0))
                    return

                if fixture.download_delay > 0:
                    time.sleep(fixture.download_delay)

                start = 0
                if range_header and range_header.startswith("bytes="):
                    spec = range_header.removeprefix("bytes=").split("-", 1)[0]
                    if spec.isdigit():
                        start = int(spec)

                total = len(data)
                if start >= total:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{total}")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return

                chunk = data[start:]
                if start > 0:
                    self.send_response(206)
                    self.send_header("Content-Range", f"bytes {start}-{total - 1}/{total}")
                else:
                    self.send_response(200)
                self.send_header("Accept-Ranges", "bytes")
                self.send_header("Content-Length", str(len(chunk)))
                self.end_headers()

                if fixture.stall_seconds > 0:
                    try:
                        self.wfile.write(chunk[:64])
                        self.wfile.flush()
                        time.sleep(fixture.stall_seconds)
                    except OSError:
                        return
                    return

                if call_num == 1 and fixture.cut_first_download_at is not None:
                    cut = min(len(chunk), fixture.cut_first_download_at)
                    try:
                        self.wfile.write(chunk[:cut])
                        self.wfile.flush()
                    except OSError:
                        pass
                    self.close_connection = True
                    return

                try:
                    self.wfile.write(chunk)
                    self.wfile.flush()
                except OSError:
                    pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the local HTTP server."""
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


@contextmanager
def _temp_home() -> Any:
    """Redirect STEALTHPLEX_HOME to a clean temporary directory."""
    with tempfile.TemporaryDirectory(prefix="stealthplex_test_") as tmp:
        home = Path(tmp) / "home"
        provision.reset_browser_cache()
        with mock.patch.dict(os.environ, {"STEALTHPLEX_HOME": str(home)}, clear=False):
            yield home
        provision.reset_browser_cache()


def test_good_install_fallback_version_and_cleanup() -> None:
    """Good install falls back when latest lacks asset, verifies SHA-256, and cleans rests."""
    srv = _ReleaseFixture()
    srv.latest_tag = "v1.102.0"
    srv.releases_html = (
        '<a href="/releases/tag/v1.102.0">v1.102.0</a>'
        '<a href="/releases/tag/v1.101.68">v1.101.68</a>'
    )
    asset, data, sha = _valid_brave_zip("1.101.68")
    srv.add_release("1.101.68", asset, data, sha)
    srv.start()
    try:
        with _temp_home() as home:
            browsers = home / "browsers"
            browsers.mkdir(parents=True)
            leftover = browsers / ".tmp-crashed-unpack"
            leftover.mkdir()
            (leftover / "junk").write_text("x", encoding="utf-8")
            broken_dir = browsers / "brave-1.99.0"
            broken_dir.mkdir()
            assert provision.find_managed_brave() is None

            buf = io.StringIO()
            msg = Messages(enabled=True, stream=buf)
            program = provision.install_brave(msg, base_url=srv.base_url, timeout=5.0)
            assert Path(program).is_file()
            assert provision.find_managed_brave() == program
            assert not leftover.exists()
            assert not broken_dir.exists()
            assert "1.101.68" in buf.getvalue()
            assert srv.base_url not in buf.getvalue()
    finally:
        srv.stop()


def test_wrong_sha256_deletes_archive_and_raises() -> None:
    """A mismatched SHA-256 deletes the downloaded file and leaves no managed copy."""
    srv = _ReleaseFixture()
    asset, data, _sha = _valid_brave_zip("1.101.68")
    srv.add_release("1.101.68", asset, data, "0" * 64)
    srv.start()
    try:
        with _temp_home() as home:
            msg = Messages(enabled=False)
            try:
                provision.install_brave(msg, base_url=srv.base_url, timeout=5.0)
            except FetchError as exc:
                assert "SHA-256 mismatch" in str(exc)
            else:
                raise AssertionError("wrong SHA-256 must raise FetchError")
            assert provision.find_managed_brave() is None
            leftover_parts = list((home / "browsers").glob("*.part"))
            assert leftover_parts == [], f"partial file not deleted: {leftover_parts}"
    finally:
        srv.stop()


def test_connection_cut_and_range_resume() -> None:
    """A mid-stream cut resumes with an HTTP Range request and finishes cleanly."""
    srv = _ReleaseFixture()
    asset, data, sha = _valid_brave_zip("1.101.68", payload_size=120_000)
    srv.add_release("1.101.68", asset, data, sha)
    srv.cut_first_download_at = len(data) // 2
    srv.start()
    try:
        with _temp_home():
            program = provision.install_brave(
                Messages(enabled=False), base_url=srv.base_url, timeout=5.0
            )
            assert Path(program).is_file()
            assert srv.download_requests == 2
            assert srv.range_requests == 1
    finally:
        srv.stop()


def test_stalled_download_times_out() -> None:
    """A stalled connection hits the stall timeout without hanging."""
    srv = _ReleaseFixture()
    asset, data, sha = _valid_brave_zip("1.101.68", payload_size=65_536)
    srv.add_release("1.101.68", asset, data, sha)
    srv.stall_seconds = 3.0
    srv.start()
    try:
        with _temp_home() as home:
            started, seen = time.monotonic(), io.StringIO()
            try:
                provision.install_brave(
                    Messages(enabled=True, stream=seen), base_url=srv.base_url, timeout=0.3
                )
            except FetchError as exc:
                assert "after 3 attempts" in str(exc)
            else:
                raise AssertionError("stalled download must raise FetchError")
            elapsed = time.monotonic() - started
            assert elapsed < 4.5, f"stall took too long: {elapsed:.2f}s"
            ends = [line for line in seen.getvalue().splitlines() if "Downloading" in line]
            assert ends[-1].startswith(("[x]", "✗")), ends
            assert provision.find_managed_brave() is None
            assert list((home / "browsers").glob("*.part")) == []
    finally:
        srv.stop()


def test_server_trouble_is_tried_again() -> None:
    """A busy server gets another chance, a missing file does not, and nothing takes for ever."""
    srv = _ReleaseFixture()
    asset, data, sha = _valid_brave_zip("1.101.68", payload_size=200_000)
    srv.add_release("1.101.68", asset, data, sha)
    srv.start()

    def install() -> str:
        return provision.install_brave(
            Messages(enabled=False), base_url=srv.base_url, timeout=0.5
        )

    try:
        for statuses, requests, problem in (
            ([503], 2, None),
            ([500, 429], 3, None),
            ([503, 503, 503], 3, "after 3 attempts: HTTP Error 503"),
            ([404], 1, "HTTP 404"),
        ):
            srv.first_statuses, srv.download_requests = statuses, 0
            with _temp_home():
                try:
                    found = install()
                except FetchError as exc:
                    assert problem and problem in str(exc), (problem, str(exc))
                else:
                    assert problem is None and Path(found).is_file(), problem
            assert srv.download_requests == requests, (problem, srv.download_requests)
        with _temp_home(), mock.patch.object(provision, "DOWNLOAD_LIMIT", -1.0):
            try:
                install()
            except FetchError as exc:
                assert "too slow" in str(exc)
            else:
                raise AssertionError("a download without an end must stop")
    finally:
        srv.stop()


def test_cancelled_download_is_not_tried_again() -> None:
    """Nobody waits any more, so the next attempts of a failed download are left out."""
    srv = _ReleaseFixture()
    asset, data, sha = _valid_brave_zip("1.101.68")
    srv.add_release("1.101.68", asset, data, sha)
    srv.start()
    stop = threading.Event()
    token = STOP.set(stop)

    def pause(_seconds: float) -> None:
        stop.set()

    try:
        srv.first_statuses = [503, 503]
        with _temp_home(), mock.patch.object(provision.time, "sleep", pause):
            try:
                provision.install_brave(Messages(enabled=False), base_url=srv.base_url, timeout=5.0)
            except FetchError as exc:
                assert "cancelled" in str(exc), exc
            else:
                raise AssertionError("a cancelled download must stop")
        assert srv.download_requests == 1, srv.download_requests
    finally:
        STOP.reset(token)
        srv.stop()


def test_running_copy_on_a_mac() -> None:
    """The list of programs decides; without a list nothing is deleted."""
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp) / "brave-1.0.0"
        copy = provision._ManagedCopy(folder, folder / "Brave", "1.0.0", 0.0)
        for code, output, running in (
            (0, f"/sbin/init\n{folder}/Brave --type=gpu\n", True),
            (0, f"{folder.resolve()}/Brave\n", True),
            (0, f"/sbin/init\n{folder}.old/Brave\n", False),
            (1, "", True),
        ):
            answer = subprocess.CompletedProcess([], code, output, "")
            with (
                mock.patch.object(provision.sys, "platform", "darwin"),
                mock.patch.object(provision.subprocess, "run", return_value=answer),
            ):
                assert provision._is_copy_running(copy) is running, (code, output)


def test_running_copy_is_noticed() -> None:
    """A browser that runs is found, also when its process hides which program it is."""
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp).resolve() / "brave-1.0.0"
        folder.mkdir()
        name = "python.exe" if os.name == "nt" else "python"
        program = folder / name
        # A copy of a small program that only waits.
        source = shutil.which("ping" if os.name == "nt" else "sleep")
        assert source
        shutil.copy2(os.path.realpath(source), program)
        copy = provision._ManagedCopy(folder, program, "1.0.0", 0.0)
        assert not provision._is_copy_running(copy)
        wait = ["-n", "30", "127.0.0.1"] if os.name == "nt" else ["30"]
        process = subprocess.Popen([str(program), *wait], stdout=subprocess.DEVNULL)
        try:
            time.sleep(0.3)
            if process.poll() is not None:
                print("  skipped test_running_copy_is_noticed: the copied program does not run")
                return
            assert provision._is_copy_running(copy)
            if sys.platform.startswith("linux"):
                with mock.patch.object(provision.os, "readlink", side_effect=PermissionError):
                    assert provision._is_copy_running(copy), "the command line names it too"
        finally:
            process.kill()
            process.wait()


def test_two_processes_only_one_downloads() -> None:
    """Two simultaneous processes serialize via lock so only one downloads Brave."""
    srv = _ReleaseFixture()
    asset, data, sha = _valid_brave_zip("1.101.68", payload_size=65_536)
    srv.add_release("1.101.68", asset, data, sha)
    srv.download_delay = 0.6
    srv.start()
    repo_root = str(Path(__file__).resolve().parents[1])
    code = (
        "import sys; "
        "from StealthPlex.progress import Messages; "
        "from StealthPlex.provision import install_brave; "
        "print(install_brave(Messages(enabled=False), base_url=sys.argv[1], timeout=10.0))"
    )
    try:
        with _temp_home() as home:
            env = dict(os.environ)
            env["STEALTHPLEX_HOME"] = str(home)
            env["PYTHONPATH"] = repo_root
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            p1 = subprocess.Popen(
                [sys.executable, "-c", code, srv.base_url],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            p2 = subprocess.Popen(
                [sys.executable, "-c", code, srv.base_url],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            out1, err1 = p1.communicate(timeout=15)
            out2, err2 = p2.communicate(timeout=15)
            assert p1.returncode == 0, err1
            assert p2.returncode == 0, err2
            assert out1.strip() == out2.strip()
            assert Path(out1.strip()).is_file()
            assert srv.download_requests == 1, f"expected 1 download, got {srv.download_requests}"
    finally:
        srv.stop()


def test_killed_process_releases_lock() -> None:
    """Killing a process holding the install lock lets the next installer proceed."""
    srv = _ReleaseFixture()
    asset, data, sha = _valid_brave_zip("1.101.68")
    srv.add_release("1.101.68", asset, data, sha)
    srv.start()
    repo_root = str(Path(__file__).resolve().parents[1])
    holder_code = (
        "import sys, time\n"
        "from pathlib import Path\n"
        "from StealthPlex.provision import _install_lock\n"
        "with _install_lock(Path(sys.argv[1])):\n"
        "    print('LOCKED', flush=True)\n"
        "    time.sleep(30)\n"
    )
    try:
        with _temp_home() as home:
            browsers = home / "browsers"
            env = dict(os.environ)
            env["STEALTHPLEX_HOME"] = str(home)
            env["PYTHONPATH"] = repo_root
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            holder = subprocess.Popen(
                [sys.executable, "-c", holder_code, str(browsers)],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert holder.stdout is not None
                line = holder.stdout.readline().strip()
                assert line == "LOCKED", f"holder failed to lock: {line!r}"
                holder.kill()
                holder.wait(timeout=5)
            finally:
                if holder.poll() is None:
                    holder.kill()
                    holder.wait(timeout=5)

            started = time.monotonic()
            program = provision.install_brave(
                Messages(enabled=False), base_url=srv.base_url, timeout=5.0
            )
            assert Path(program).is_file()
            assert time.monotonic() - started < 5.0
    finally:
        srv.stop()


def test_unsafe_zip_paths_rejected() -> None:
    """Archives containing traversal, absolute paths, or escaping symlinks are rejected."""
    bad_cases = [
        ({"../escape.txt": b"boom"}, None),
        ({"/etc/passwd": b"boom"}, None),
        ({"C:\\Windows\\evil.dll": b"boom"}, None),
        ({"sub/link": b"../../outside"}, {"sub/link": 0o120777}),
    ]
    for entries, modes in bad_cases:
        with tempfile.TemporaryDirectory() as tmp:
            zip_path = Path(tmp) / "bad.zip"
            dest = Path(tmp) / "out"
            zip_path.write_bytes(_make_zip_bytes(entries, modes=modes))
            try:
                provision._unpack_zip(zip_path, dest, "brave")
            except FetchError as exc:
                assert "unsafe" in str(exc).lower()
            else:
                raise AssertionError(f"unsafe ZIP {entries!r} must raise FetchError")
            assert not (Path(tmp) / "escape.txt").exists()


def test_executable_bit_preserved_posix() -> None:
    """POSIX unpack preserves executable permissions from ZIP external_attr."""
    if os.name == "nt":
        print("  skipped test_executable_bit_preserved_posix: requires POSIX permissions")
        return
    with tempfile.TemporaryDirectory() as tmp:
        zip_path = Path(tmp) / "brave.zip"
        dest = Path(tmp) / "out"
        zip_path.write_bytes(
            _make_zip_bytes(
                {"brave": b"#!/bin/sh\n", "data.pak": b"abc"},
                modes={"brave": 0o100755, "data.pak": 0o100644},
            )
        )
        provision._unpack_zip(zip_path, dest, "brave")
        assert os.access(dest / "brave", os.X_OK)
        assert not os.access(dest / "data.pak", os.X_OK)


def test_renewal_after_21_days_and_failed_renewal_cooldown() -> None:
    """Copies older than 21 days renew; failed renewals keep the old copy and wait 1 day."""
    srv = _ReleaseFixture()
    srv.latest_tag = "v1.102.0"
    asset_new, data_new, sha_new = _valid_brave_zip("1.102.0")
    srv.add_release("1.102.0", asset_new, data_new, sha_new)
    srv.start()
    try:
        with _temp_home() as home:
            spec = provision._platform_spec()
            old_dir = home / "browsers" / "brave-1.100.0"
            old_prog = old_dir / spec.program_relpath
            old_prog.parent.mkdir(parents=True, exist_ok=True)
            old_prog.write_bytes(b"old-brave")
            if os.name != "nt":
                os.chmod(old_prog, 0o755)
            old_ts = time.time() - (22 * 24 * 60 * 60)
            provision._write_marker(
                old_dir,
                version="1.100.0",
                program_relpath=spec.program_relpath,
                platform_key=spec.key,
                sha256="a" * 64,
                installed_at=old_ts,
            )

            # 1. Failed renewal: old copy stays, no error raised, cooldown blocks immediate retry.
            attempts = {"count": 0}

            def _failing_install(*_args: Any, **_kwargs: Any) -> str:
                """Simulate an offline failure during renewal."""
                attempts["count"] += 1
                raise FetchError("offline")

            with (
                mock.patch.object(provision.sys, "platform", "win32"),
                mock.patch.object(provision, "has_chrome", return_value=False),
                mock.patch.object(provision, "installed_brave", return_value=None),
                mock.patch.object(provision, "install_brave", side_effect=_failing_install),
            ):
                provision.ensure_browser(Messages(enabled=False))
                assert attempts["count"] == 1
                assert provision.find_managed_brave() == str(old_prog)

                provision.reset_browser_cache()
                provision.ensure_browser(Messages(enabled=False))
                assert attempts["count"] == 1, "failed renewal must wait 1 day before retrying"

            # 2. After > 1 day cooldown, renewal succeeds and replaces old copy with 1.102.0.
            provision._record_renew_failure(time.time() - (25 * 60 * 60))
            provision.reset_browser_cache()
            with (
                mock.patch.object(provision, "RELEASES_BASE_URL", srv.base_url),
                mock.patch.object(provision.sys, "platform", sys.platform),
                mock.patch.object(provision, "has_chrome", return_value=False),
                mock.patch.object(provision, "installed_brave", return_value=None),
                mock.patch.object(provision, "missing_linux_parts", return_value=[]),
            ):
                provision.ensure_browser(Messages(enabled=False))
            renewed = provision.find_managed_brave()
            assert renewed is not None and "brave-1.102.0" in renewed
            assert not old_dir.exists()
    finally:
        srv.stop()


def test_linux_package_selection_apt_and_dnf_and_root_install() -> None:
    """Apt selects t64 vs legacy names cleanly, dnf selects RPM names, and root runs install."""
    ldd_out = (
        "\tlibnss3.so => not found\n"
        "\tlibasound.so.2 => not found\n"
        "\tlibgbm.so.1 => not found\n"
        "\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x0000)\n"
    )

    # Case 1: Ubuntu 24.04 apt with libasound2t64 available and no fonts
    def _apt_2404_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        """Simulate ldd, apt-cache, and empty fc-list on Ubuntu 24.04."""
        if cmd[0] == "ldd":
            return subprocess.CompletedProcess(cmd, 0, ldd_out, "")
        if cmd[:2] == ["apt-cache", "show"]:
            pkg = cmd[2]
            if pkg in ("libasound2t64", "fonts-liberation"):
                return subprocess.CompletedProcess(cmd, 0, f"Package: {pkg}\n", "")
            return subprocess.CompletedProcess(cmd, 100, "", "No packages found")
        if cmd[0] == "fc-list":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    apt_bins = {"apt-get": "/usr/bin/apt-get", "apt-cache": "/usr/bin/apt-cache",
                "ldd": "/usr/bin/ldd", "fc-list": "/usr/bin/fc-list"}
    with (
        mock.patch.object(provision.sys, "platform", "linux"),
        mock.patch.object(provision.shutil, "which", apt_bins.get),
        mock.patch.object(provision.subprocess, "run", side_effect=_apt_2404_run),
    ):
        parts = provision.missing_linux_parts("/opt/brave/brave")
    assert parts == ["libnss3", "libasound2t64", "libgbm1", "fonts-liberation"], parts

    # Case 2: Debian 12 apt with libasound2 (no t64) and fonts already installed
    def _apt_deb12_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        """Simulate ldd, legacy apt-cache, and populated fc-list on Debian 12."""
        if cmd[0] == "ldd":
            return subprocess.CompletedProcess(cmd, 0, "\tlibasound.so.2 => not found\n", "")
        if cmd[:2] == ["apt-cache", "show"]:
            if cmd[2] == "libasound2":
                return subprocess.CompletedProcess(cmd, 0, "Package: libasound2\n", "")
            return subprocess.CompletedProcess(cmd, 100, "", "")
        if cmd[0] == "fc-list":
            return subprocess.CompletedProcess(cmd, 0, "DejaVu Sans\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with (
        mock.patch.object(provision.sys, "platform", "linux"),
        mock.patch.object(provision.shutil, "which", apt_bins.get),
        mock.patch.object(provision.subprocess, "run", side_effect=_apt_deb12_run),
    ):
        parts_deb12 = provision.missing_linux_parts("/opt/brave/brave")
    assert parts_deb12 == ["libasound2"], parts_deb12

    # Case 3: Fedora / dnf
    def _dnf_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        """Simulate ldd, dnf info, and empty fc-list on Fedora."""
        if cmd[0] == "ldd":
            return subprocess.CompletedProcess(cmd, 0, ldd_out, "")
        if cmd[:2] == ["dnf", "info"]:
            return subprocess.CompletedProcess(cmd, 0, f"Name : {cmd[2]}\n", "")
        if cmd[0] == "fc-list":
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    dnf_bins = {"dnf": "/usr/bin/dnf", "ldd": "/usr/bin/ldd", "fc-list": "/usr/bin/fc-list"}
    with (
        mock.patch.object(provision.sys, "platform", "linux"),
        mock.patch.object(provision.shutil, "which", dnf_bins.get),
        mock.patch.object(provision.subprocess, "run", side_effect=_dnf_run),
    ):
        dnf_parts = provision.missing_linux_parts("/opt/brave/brave")
    assert dnf_parts == [
        "nss",
        "alsa-lib",
        "mesa-libgbm",
        "liberation-fonts",
    ], dnf_parts

    # Case 4: root install runs apt-get update then apt-get install with DEBIAN_FRONTEND
    recorded: list[tuple[list[str], dict[str, str] | None]] = []

    def _record_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        """Record apt commands executed as root."""
        recorded.append((list(cmd), kwargs.get("env")))
        if cmd[:2] == ["apt-cache", "show"]:
            return subprocess.CompletedProcess(cmd, 0, f"Package: {cmd[2]}\n", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with (
        _temp_home(),
        mock.patch.object(provision.shutil, "which", apt_bins.get),
        mock.patch.object(provision.os, "geteuid", create=True, return_value=0),
        mock.patch.object(provision.subprocess, "run", side_effect=_record_run),
    ):
        provision.install_linux_parts(["libgbm1", "libasound2t64"], Messages(enabled=False))

    cmds = [c for c, _ in recorded]
    assert cmds[0] == ["apt-get", "update"]
    install_entry = next((c, e) for c, e in recorded if c[:2] == ["apt-get", "install"])
    assert install_entry[0] == [
        "apt-get", "install", "-y", "--no-install-recommends", "libgbm1", "libasound2t64",
    ]
    assert install_entry[1] is not None
    assert install_entry[1].get("DEBIAN_FRONTEND") == "noninteractive"

    # Case 5: root install on dnf
    dnf_recorded: list[list[str]] = []

    def _record_dnf(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        """Record dnf commands executed as root."""
        dnf_recorded.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with (
        _temp_home(),
        mock.patch.object(provision.shutil, "which", dnf_bins.get),
        mock.patch.object(provision.os, "geteuid", create=True, return_value=0),
        mock.patch.object(provision.subprocess, "run", side_effect=_record_dnf),
    ):
        provision.install_linux_parts(["mesa-libgbm", "nss"], Messages(enabled=False))
    assert dnf_recorded == [["dnf", "install", "-y", "mesa-libgbm", "nss"]]


def test_not_root_raises_exact_command_and_never_calls_sudo() -> None:
    """Non-root install_linux_parts never spawns sudo and gives the exact distro command."""
    run_mock = mock.Mock()
    for mgr, bins, expected in (
        (
            "apt",
            {"apt-get": "/usr/bin/apt-get"},
            "sudo apt-get update && "
            "sudo apt-get install -y --no-install-recommends libgbm1 libnss3",
        ),
        (
            "dnf",
            {"dnf": "/usr/bin/dnf"},
            "sudo dnf install -y mesa-libgbm nss",
        ),
    ):
        pkgs = ["libgbm1", "libnss3"] if mgr == "apt" else ["mesa-libgbm", "nss"]
        with (
            mock.patch.object(provision.shutil, "which", bins.get),
            mock.patch.object(provision.os, "geteuid", create=True, return_value=1000),
            mock.patch.object(provision.subprocess, "run", run_mock),
        ):
            try:
                provision.install_linux_parts(pkgs, Messages(enabled=False))
            except EngineUnavailable as exc:
                assert exc.engine == "browser"
                assert expected in str(exc), str(exc)
            else:
                raise AssertionError(f"non-root {mgr} must raise EngineUnavailable")
    assert run_mock.call_count == 0


def test_no_download_alpine_unknown_cpu_and_chrome_fallback() -> None:
    """STEALTHPLEX_NO_DOWNLOAD, Alpine/musl, unknown CPU, and Linux Chrome fallback behave."""
    # 1. STEALTHPLEX_NO_DOWNLOAD=1 with no browser raises clear EngineUnavailable.
    with _temp_home():
        with (
            mock.patch.dict(os.environ, {"STEALTHPLEX_NO_DOWNLOAD": "1"}, clear=False),
            mock.patch.object(provision, "has_chrome", return_value=False),
            mock.patch.object(provision, "installed_brave", return_value=None),
            mock.patch.object(provision, "install_brave") as inst,
        ):
            try:
                provision.ensure_browser(Messages(enabled=False))
            except EngineUnavailable as exc:
                assert "STEALTHPLEX_NO_DOWNLOAD" in str(exc)
            else:
                raise AssertionError("NO_DOWNLOAD with no browser must raise EngineUnavailable")
            assert inst.call_count == 0

    # 2. STEALTHPLEX_NO_DOWNLOAD=1 on Linux with Brave present skips package install.
    with _temp_home():
        with (
            mock.patch.dict(os.environ, {"STEALTHPLEX_NO_DOWNLOAD": "1"}, clear=False),
            mock.patch.object(provision.sys, "platform", "linux"),
            mock.patch.object(provision, "installed_brave", return_value="/opt/brave/brave"),
            mock.patch.object(provision, "missing_linux_parts", return_value=["libgbm1"]),
            mock.patch.object(provision.subprocess, "run") as command,
        ):
            try:
                provision.ensure_browser(Messages(enabled=False))
            except BrowserUnavailable as exc:
                assert "libgbm1" in str(exc), str(exc)
            else:
                raise AssertionError("missing packages must be named")
            assert command.call_count == 0

    # 3. Alpine/musl raises clear EngineUnavailable without attempting download.
    with _temp_home():
        with (
            mock.patch.object(provision.sys, "platform", "linux"),
            mock.patch.object(provision.platform, "machine", return_value="x86_64"),
            mock.patch.object(provision, "_is_musl_linux", return_value=True),
            mock.patch.object(provision, "has_chrome", return_value=False),
            mock.patch.object(provision, "installed_brave", return_value=None),
        ):
            try:
                provision.ensure_browser(Messages(enabled=False))
            except EngineUnavailable as exc:
                assert "musl" in str(exc).lower() or "alpine" in str(exc).lower()
            else:
                raise AssertionError("Alpine/musl must raise EngineUnavailable")

    # 4. Unknown CPU raises clear EngineUnavailable without attempting download.
    with _temp_home():
        with (
            mock.patch.object(provision.sys, "platform", "linux"),
            mock.patch.object(provision.platform, "machine", return_value="riscv64"),
            mock.patch.object(provision, "_is_musl_linux", return_value=False),
            mock.patch.object(provision, "has_chrome", return_value=False),
            mock.patch.object(provision, "installed_brave", return_value=None),
        ):
            try:
                provision.ensure_browser(Messages(enabled=False))
            except EngineUnavailable as exc:
                assert "riscv64" in str(exc)
            else:
                raise AssertionError("unknown CPU must raise EngineUnavailable")

    # 5. Linux with Chrome but without Brave: Brave install fails -> logs and continues.
    with _temp_home():
        buf = io.StringIO()
        msg = Messages(enabled=True, stream=buf)
        with (
            mock.patch.object(provision.sys, "platform", "linux"),
            mock.patch.object(provision.platform, "machine", return_value="x86_64"),
            mock.patch.object(provision, "_is_musl_linux", return_value=False),
            mock.patch.object(provision, "has_chrome", return_value=True),
            mock.patch.object(provision, "installed_brave", return_value=None),
            mock.patch.object(provision, "install_brave", side_effect=FetchError("offline")),
        ):
            provision.ensure_browser(msg)
        assert "Chrome" in buf.getvalue()

    # 6. Positive result cache makes subsequent ensure_browser() calls under 5 ms.
    with _temp_home():
        with (
            mock.patch.object(provision.sys, "platform", "win32"),
            mock.patch.object(provision, "has_chrome", return_value=True) as chrome_check,
        ):
            provision.ensure_browser(Messages(enabled=False))
            assert chrome_check.call_count == 1
            started = time.perf_counter()
            for _ in range(50):
                provision.ensure_browser(Messages(enabled=False))
            elapsed_ms = (time.perf_counter() - started) * 1000
            assert chrome_check.call_count == 1
            assert elapsed_ms < 5.0, f"cached ensure_browser too slow: {elapsed_ms:.2f}ms"


def test_failed_setup_is_not_tried_again_at_once() -> None:
    """Many requests share one failed setup, and later ones try again."""
    with (
        _temp_home(),
        mock.patch.object(provision, "has_chrome", return_value=False),
        mock.patch.object(provision, "installed_brave", return_value=None),
        mock.patch.object(provision, "install_brave", side_effect=FetchError("offline")) as setup,
    ):
        text = io.StringIO()
        for _ in range(3):
            try:
                provision.ensure_browser(Messages(stream=text))
            except BrowserUnavailable as exc:
                assert "offline" in str(exc)
            else:
                raise AssertionError("a failed setup must be reported")
        assert setup.call_count == 1 and text.getvalue().count("offline") == 1
        provision._CHECKED = {key: (0.0, text) for key, (_, text) in provision._CHECKED.items()}
        with mock.patch.object(provision, "_TRY_AGAIN_AFTER", 0.0):
            try:
                provision.ensure_browser(Messages(enabled=False))
            except BrowserUnavailable:
                pass
        assert setup.call_count == 2


def test_parallel_requests_share_one_setup() -> None:
    """Requests for different sites wait for the same browser, and only one sets it up."""
    with (
        _temp_home(),
        mock.patch.object(provision, "has_chrome", return_value=False),
        mock.patch.object(provision, "installed_brave", return_value=None),
        mock.patch.object(provision, "missing_linux_parts", return_value=[]),
        mock.patch.object(
            provision, "install_brave", side_effect=lambda _: time.sleep(0.3) or "brave"
        ) as setup,
    ):
        quiet = Messages(enabled=False)
        threads = [
            threading.Thread(target=provision.ensure_browser, args=(quiet,)) for _ in range(5)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        assert not any(thread.is_alive() for thread in threads)
        assert setup.call_count == 1


def test_cancelled_task_stops_the_download() -> None:
    """A cancelled async task ends the download, leaves no file and blocks nobody."""
    srv = _ReleaseFixture()
    asset, data, sha = _valid_brave_zip("1.101.68", payload_size=2_000_000)
    srv.add_release("1.101.68", asset, data, sha)
    srv.start()
    stop = threading.Event()
    token = STOP.set(stop)
    try:
        with _temp_home() as home:
            stop.set()
            try:
                provision.install_brave(
                    Messages(enabled=False), base_url=srv.base_url, timeout=5.0
                )
            except FetchError as exc:
                assert "cancelled" in str(exc)
            else:
                raise AssertionError("a cancelled download must stop")
            rest = [path.name for path in (home / "browsers").iterdir()]
            assert rest == [provision.LOCK_FILENAME], rest
            stop.clear()
            assert provision.install_brave(
                Messages(enabled=False), base_url=srv.base_url, timeout=5.0
            )
    finally:
        STOP.reset(token)
        srv.stop()


def test_messages_non_tty_tty_cp1252_none_and_threads() -> None:
    """Messages works in non-tty, tty, cp1252, None/closed streams, and across threads."""
    # 1. Lazy rich import check in a fresh subprocess.
    repo_root = str(Path(__file__).resolve().parents[1])
    env = dict(os.environ, PYTHONPATH=repo_root, PYTHONDONTWRITEBYTECODE="1")
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; import StealthPlex.progress; print('rich' in sys.modules)",
        ],
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    assert probe.stdout.strip() == "False", "importing progress.py must not import rich"

    # 2. Automatic non-tty mode: only important steps and downloads, plain lines, no ANSI.
    buf = io.StringIO()
    msg = Messages(enabled=None, stream=buf)
    with msg.step("minor step", important=False):
        pass
    with msg.step("Starting setup", important=True) as s:
        s.done("Brave passed the Cloudflare check")
    with msg.download("Downloading Brave", 1000) as advance:
        for _ in range(4):
            advance(250)
    try:
        with msg.step("Failing step", important=True) as s:
            s.failed("Setup failed cleanly")
            raise ValueError("boom")
    except ValueError as exc:
        assert str(exc) == "boom"
    else:
        raise AssertionError("step() must propagate body exceptions")

    text = buf.getvalue()
    assert "minor step" not in text
    assert "Brave passed the Cloudflare check" in text
    assert "Setup failed cleanly" in text
    assert "25%" in text and "50%" in text and "75%" in text
    assert not _ANSI_RE.search(text), f"ANSI escape in plain output: {text!r}"
    assert "\r" not in text

    # 3. STEALTHPLEX_QUIET=1 silences everything.
    quiet_buf = io.StringIO()
    with mock.patch.dict(os.environ, {"STEALTHPLEX_QUIET": "1"}, clear=False):
        qmsg = Messages(enabled=True, stream=quiet_buf)
        qmsg.say("hidden")
        with qmsg.step("hidden", important=True):
            pass
        with qmsg.download("hidden", 100) as adv:
            adv(100)
    assert quiet_buf.getvalue() == ""

    # 4. TTY mode with NO_COLOR and concurrent threads (no Rich LiveError).
    class _FakeTty(io.StringIO):
        """In-memory UTF-8 TTY stream for Rich concurrency tests."""

        encoding = "utf-8"

        def isatty(self) -> bool:
            """Report interactive terminal capability."""
            return True

    tty = _FakeTty()
    errors: list[BaseException] = []

    def _worker(idx: int) -> None:
        """Run one step and download from a worker thread."""
        try:
            tmsg = Messages(enabled=None, stream=tty)
            with tmsg.step(f"Worker {idx}") as st:
                time.sleep(0.03)
                st.done(f"Worker {idx} done")
            with tmsg.download(f"DL {idx}", 1000) as adv:
                adv(500)
                adv(500)
        except BaseException as exc:
            errors.append(exc)

    with mock.patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False):
        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
    assert errors == [], f"concurrent TTY messages failed: {errors}"
    tty_text = tty.getvalue()
    assert "Worker 0 done" in tty_text and "Worker 3 done" in tty_text

    # 5. cp1252 stream (both non-tty and tty): no UnicodeEncodeError, ASCII signs used.
    for is_tty in (False, True):
        raw = io.BytesIO()
        cp_stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict")
        cp_stream.isatty = lambda _v=is_tty: _v  # type: ignore[method-assign]
        cmsg = Messages(enabled=True, stream=cp_stream)
        cmsg.say("Check ✓ and — symbol")
        with cmsg.step("CP1252 step", important=True) as st:
            st.done("CP1252 ok")
        with cmsg.download("CP1252 dl", 1000) as adv:
            adv(500)
            adv(500)
        cp_stream.flush()
        decoded = raw.getvalue().decode("cp1252")
        assert "[ok]" in decoded, f"expected ASCII sign on cp1252 (tty={is_tty}): {decoded!r}"

    # 6. stderr=None, closed stream, and broken stream never raise.
    with mock.patch.object(sys, "stderr", None):
        nmsg = Messages(enabled=None)
        nmsg.say("safe")
        with nmsg.step("safe", important=True):
            pass
        with nmsg.download("safe", 100) as adv:
            adv(50)

    closed = io.StringIO()
    closed.close()
    cl_msg = Messages(enabled=True, stream=closed)
    cl_msg.say("safe")
    with cl_msg.step("safe", important=True):
        pass

    class _BrokenStream:
        """Stream whose writes always fail with BrokenPipeError."""

        closed = False
        encoding = "utf-8"

        def isatty(self) -> bool:
            """Report non-terminal stream."""
            return False

        def write(self, _data: str) -> int:
            """Raise BrokenPipeError on write."""
            raise BrokenPipeError("pipe gone")

        def flush(self) -> None:
            """Raise BrokenPipeError on flush."""
            raise BrokenPipeError("pipe gone")

    bmsg = Messages(enabled=True, stream=_BrokenStream())  # type: ignore[arg-type]
    bmsg.say("safe")
    with bmsg.step("safe", important=True):
        pass

    # 7. Messages writes only to stderr, never stdout.
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with mock.patch.object(sys, "stdout", out_buf), mock.patch.object(sys, "stderr", err_buf):
        smsg = Messages(enabled=True)
        smsg.say("stderr only")
        with smsg.step("step stderr", important=True):
            pass
    assert out_buf.getvalue() == ""
    assert "stderr only" in err_buf.getvalue()


def test_running_old_copy_is_preserved_during_cleanup() -> None:
    """Installing a newer copy removes idle older copies but preserves running ones."""
    srv = _ReleaseFixture()
    srv.latest_tag = "v1.102.0"
    asset, data, sha = _valid_brave_zip("1.102.0")
    srv.add_release("1.102.0", asset, data, sha)
    srv.start()
    try:
        with _temp_home() as home:
            spec = provision._platform_spec()
            browsers = home / "browsers"
            old_ts = time.time() - (25 * 24 * 60 * 60)
            for ver in ("1.99.0", "1.100.0"):
                d = browsers / f"brave-{ver}"
                prog = d / spec.program_relpath
                prog.parent.mkdir(parents=True, exist_ok=True)
                prog.write_bytes(b"old")
                if os.name != "nt":
                    os.chmod(prog, 0o755)
                provision._write_marker(
                    d,
                    version=ver,
                    program_relpath=spec.program_relpath,
                    platform_key=spec.key,
                    sha256="b" * 64,
                    installed_at=old_ts,
                )

            def _fake_running(copy: provision._ManagedCopy) -> bool:
                """Pretend 1.100.0 is still running while 1.99.0 is idle."""
                return copy.version == "1.100.0"

            with mock.patch.object(provision, "_is_copy_running", side_effect=_fake_running):
                newest = provision.install_brave(
                    Messages(enabled=False), base_url=srv.base_url, timeout=5.0
                )
            assert "brave-1.102.0" in newest
            assert not (browsers / "brave-1.99.0").exists()
            assert (browsers / "brave-1.100.0").exists()
            assert provision.find_managed_brave() == newest
    finally:
        srv.stop()


def main() -> None:
    """Run all offline progress and provisioning tests."""
    test_good_install_fallback_version_and_cleanup()
    test_wrong_sha256_deletes_archive_and_raises()
    test_connection_cut_and_range_resume()
    test_stalled_download_times_out()
    test_server_trouble_is_tried_again()
    test_cancelled_download_is_not_tried_again()
    test_running_copy_on_a_mac()
    test_running_copy_is_noticed()
    test_two_processes_only_one_downloads()
    test_killed_process_releases_lock()
    test_unsafe_zip_paths_rejected()
    test_executable_bit_preserved_posix()
    test_renewal_after_21_days_and_failed_renewal_cooldown()
    test_linux_package_selection_apt_and_dnf_and_root_install()
    test_not_root_raises_exact_command_and_never_calls_sudo()
    test_no_download_alpine_unknown_cpu_and_chrome_fallback()
    test_failed_setup_is_not_tried_again_at_once()
    test_parallel_requests_share_one_setup()
    test_cancelled_task_stops_the_download()
    test_messages_non_tty_tty_cp1252_none_and_threads()
    test_running_old_copy_is_preserved_during_cleanup()
    print("Provision and progress tests passed.")


if __name__ == "__main__":
    main()
