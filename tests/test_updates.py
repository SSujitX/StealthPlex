"""Offline tests for .github/scripts/newest_engines.py."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import sys
import tempfile
import urllib.error
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable
from unittest import mock

SCRIPT = Path(__file__).resolve().parent.parent / ".github" / "scripts" / "newest_engines.py"


def _load_module() -> Any:
    """Load the update script as a module."""
    spec = importlib.util.spec_from_file_location("newest_engines", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


module = _load_module()
NOW = datetime(2027, 1, 2, 12, 0, tzinfo=timezone.utc)
PROJECT = (
    "# top comment\r\n"
    "[project]\r\n"
    'name = "StealthPlex"\r\n'
    'requires-python = ">=3.11"  # supported\r\n'
    "# the oldest versions below are raised by the bot\r\n"
    "dependencies = [\r\n"
    '    "curl-cffi>=0.18.0",  # http engine\r\n'
    '    "rich",\r\n'
    '    "scrapling[fetchers]>=0.5.4",\r\n'
    '    "seleniumbase>=4.60.6",\r\n'
    '    "wreq>=0.13.1",  # comment keeps "wreq>=0.1.0"\r\n'
    '    # "wreq>=0.0.1",\r\n'
    "]\r\n"
    "\r\n"
    "[project.optional-dependencies]\r\n"
    'all = []\r\n'
)


def _file(
    *,
    uploaded: datetime | None = None,
    requires_python: str | None = ">=3.9",
    yanked: bool = False,
) -> dict[str, Any]:
    """Return one PyPI file entry."""
    moment = uploaded or (NOW - timedelta(days=3))
    stamp = moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "filename": "example.whl",
        "yanked": yanked,
        "requires_python": requires_python,
        "upload_time_iso_8601": stamp,
    }


def _payload(
    releases: dict[str, list[dict[str, Any]]] | None = None,
    newest: str = "0.18.1",
    **options: Any,
) -> dict[str, Any]:
    """Return a fake PyPI JSON answer with one newest final release."""
    if releases is None:
        releases = {newest: [_file(**options)]}
    return {"info": {"version": max(releases)}, "releases": releases}


def _fetcher(payloads: dict[str, dict[str, Any]]) -> Callable[[str], dict[str, Any]]:
    """Return a fake fetch function keyed by package name."""

    def fetch(url: str) -> dict[str, Any]:
        name = urllib.parse.unquote(url.split("/pypi/")[1].split("/")[0])
        return payloads[name]

    return fetch


def _one_engine(
    *,
    name: str = "curl-cffi",
    current: str = "0.18.0",
    payload: dict[str, Any],
) -> tuple[str, list[tuple[str, str, str]]]:
    """Run the update on a one-engine pyproject and return the new text and changes."""
    text = (
        "[project]\n"
        'requires-python = ">=3.11"\n'
        "dependencies = [\n"
        f'    "{name}>={current}",\n'
        "]\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "pyproject.toml"
        path.write_bytes(text.encode("utf-8"))
        changes = module.update(path, now=NOW, fetch=_fetcher({name: payload}))
        return path.read_bytes().decode("utf-8"), changes


def _all_engines_payloads() -> dict[str, dict[str, Any]]:
    """Return payloads with one newer version for every engine."""
    return {
        "curl-cffi": _payload(newest="0.18.1"),
        "scrapling": _payload(newest="0.5.5"),
        "seleniumbase": _payload(newest="4.60.7"),
        "wreq": _payload(newest="0.13.2"),
    }


def test_new_version_and_output() -> None:
    """A newer final release raises the bound and prints changed and summary."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "pyproject.toml"
        path.write_bytes(PROJECT.encode("utf-8"))
        payloads = _all_engines_payloads()
        stdout = io.StringIO()
        with mock.patch.object(module, "_get_json", _fetcher(payloads)):
            with mock.patch.object(sys, "argv", ["newest_engines.py", str(path)]):
                with contextlib.redirect_stdout(stdout):
                    code = module.main()
        assert code == 0
        lines = stdout.getvalue().splitlines()
        assert lines == [
            "changed=true",
            "summary=curl-cffi 0.18.1, scrapling 0.5.5, seleniumbase 4.60.7, wreq 0.13.2",
        ]
        expected = (
            PROJECT.replace("curl-cffi>=0.18.0", "curl-cffi>=0.18.1")
            .replace("scrapling[fetchers]>=0.5.4", "scrapling[fetchers]>=0.5.5")
            .replace("seleniumbase>=4.60.6", "seleniumbase>=4.60.7")
            .replace("wreq>=0.13.1", "wreq>=0.13.2")
        )
        assert path.read_bytes() == expected.encode("utf-8")


def test_prerelease_skipped() -> None:
    """Pre-releases do not become the newest bound."""
    payload = _payload(
        {
            "0.19.0rc1": [_file()],
            "0.19.0b1": [_file()],
            "0.19.0.dev1": [_file()],
            "0.18.5": [_file()],
        }
    )
    text, changes = _one_engine(payload=payload)
    assert changes == [("curl-cffi", "0.18.0", "0.18.5")]
    assert '"curl-cffi>=0.18.5"' in text


def test_yanked_skipped() -> None:
    """A yanked release is ignored, even when it is the highest version."""
    payload = _payload(
        {
            "0.19.0": [_file(yanked=True)],
            "0.18.5": [_file()],
        }
    )
    text, changes = _one_engine(payload=payload)
    assert changes == [("curl-cffi", "0.18.0", "0.18.5")]
    assert '"curl-cffi>=0.18.5"' in text


def test_too_young_skipped() -> None:
    """A release younger than 24 hours waits for the next day."""
    payload = _payload(
        {
            "0.19.0": [_file(uploaded=NOW - timedelta(hours=23))],
            "0.18.5": [_file(uploaded=NOW - timedelta(hours=25))],
        }
    )
    text, changes = _one_engine(payload=payload)
    assert changes == [("curl-cffi", "0.18.0", "0.18.5")]
    assert '"curl-cffi>=0.18.5"' in text


def test_requires_python_too_high() -> None:
    """A release that drops Python 3.11 is skipped."""
    payload = _payload(
        {
            "0.19.0": [_file(requires_python=">=3.12")],
            "0.18.5": [_file(requires_python=">=3.10")],
        }
    )
    text, changes = _one_engine(payload=payload)
    assert changes == [("curl-cffi", "0.18.0", "0.18.5")]
    assert '"curl-cffi>=0.18.5"' in text
    assert module._allows_all_supported(">=3.10", ">=3.11")
    assert not module._allows_all_supported(">=3.12", ">=3.11")
    assert not module._allows_all_supported("<3.14", ">=3.11")
    assert module._allows_all_supported(">=3.9,<4", ">=3.11")
    assert module._allows_all_supported(">=3.10,<3.15", ">=3.11")
    assert module._allows_all_supported(">=3.8, !=3.0.*, !=3.1.*, !=3.9.7", ">=3.11")
    assert not module._allows_all_supported(">=3.8, !=3.12.*", ">=3.11")
    assert not module._allows_all_supported(">=3.11.5", ">=3.11")


def test_version_compare_46010() -> None:
    """4.60.10 is newer than 4.60.9, unlike a text comparison would say."""
    payload = _payload(
        {
            "4.60.9": [_file()],
            "4.60.10": [_file()],
        }
    )
    text, changes = _one_engine(name="seleniumbase", current="4.60.9", payload=payload)
    assert changes == [("seleniumbase", "4.60.9", "4.60.10")]
    assert '"seleniumbase>=4.60.10"' in text

    older = _payload({"4.60.9": [_file()]})
    text, changes = _one_engine(name="seleniumbase", current="4.60.10", payload=older)
    assert changes == []
    assert '"seleniumbase>=4.60.10"' in text


def test_update_after_a_post_release() -> None:
    """A bound with .post1 is raised again when the next version comes."""
    payload = _payload({"0.18.1.post1": [_file()]})
    text, changes = _one_engine(payload=payload)
    assert changes == [("curl-cffi", "0.18.0", "0.18.1.post1")] and "0.18.1.post1" in text
    text, changes = _one_engine(current="0.18.1.post1", payload=_payload(newest="0.19.0"))
    assert changes == [("curl-cffi", "0.18.1.post1", "0.19.0")] and '>=0.19.0"' in text


def test_nothing_new_keeps_file() -> None:
    """When every bound is already newest, changed=false and nothing is written."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "pyproject.toml"
        path.write_bytes(PROJECT.encode("utf-8"))
        payloads = {
            "curl-cffi": _payload(newest="0.18.0"),
            "scrapling": _payload(newest="0.5.4"),
            "seleniumbase": _payload(newest="4.60.6"),
            "wreq": _payload(newest="0.13.1"),
        }
        stdout = io.StringIO()
        with mock.patch.object(module, "_get_json", _fetcher(payloads)):
            with mock.patch.object(sys, "argv", ["newest_engines.py", str(path)]):
                with contextlib.redirect_stdout(stdout):
                    code = module.main()
        assert code == 0
        assert stdout.getvalue().splitlines() == ["changed=false", "summary="]
        assert path.read_bytes() == PROJECT.encode("utf-8")


def test_chrome_version_is_raised() -> None:
    """The number in chrome.py follows the Chrome most people get; a failed lookup can wait."""
    def answer(version: str) -> Callable[[str], dict[str, Any]]:
        return lambda _url: {"releases": [{"version": version, "fraction": 1}]}

    def offline(_url: str) -> dict[str, Any]:
        raise module.UpdateError("offline")

    text = b"# a comment\r\nCHROME_VERSION = 159\r\nOTHER = 159\r\n"
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "chrome.py"
        assert module.update_chrome(path, fetch=answer("160.0.1.2")) == []
        path.write_bytes(text)
        with contextlib.redirect_stderr(io.StringIO()):
            for fetch in (answer("159.0.1.2"), answer("158.0.1.2"), answer("?"), offline):
                assert module.update_chrome(path, fetch=fetch) == []
            assert module.update_chrome(path, fetch=lambda _url: {"releases": []}) == []
        newer = answer("160.0.8195.44")
        assert module.update_chrome(path, write=False, fetch=newer) == [("Chrome", "159", "160")]
        assert path.read_bytes() == text
        module.update_chrome(path, fetch=newer)
        assert path.read_bytes() == text.replace(b"VERSION = 159", b"VERSION = 160")
    real = SCRIPT.parents[2] / module.CHROME_FILE
    assert module.CHROME_LINE.search(real.read_bytes()), "the workflow must find the number"


def test_network_error_exits_1() -> None:
    """A network error prints a clear message, exits 1 and keeps the file."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "pyproject.toml"
        path.write_bytes(PROJECT.encode("utf-8"))

        def offline(*args: Any, **kwargs: Any) -> Any:
            raise urllib.error.URLError("offline")

        stderr = io.StringIO()
        with mock.patch.object(module, "urlopen", offline):
            with mock.patch.object(sys, "argv", ["newest_engines.py", str(path)]):
                with contextlib.redirect_stderr(stderr):
                    code = module.main()
        assert code == 1
        message = stderr.getvalue()
        assert "error:" in message
        assert "curl-cffi" in message
        assert "offline" in message
        assert path.read_bytes() == PROJECT.encode("utf-8")


def test_comments_and_lf_kept() -> None:
    """LF line endings and comments stay exactly as they were."""
    original = (
        "[project]\n"
        'requires-python = ">=3.11"\n'
        "dependencies = [\n"
        '    # "wreq>=0.0.1",\n'
        '    "wreq>=0.13.1",  # keep\n'
        "]\n"
    )
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "pyproject.toml"
        path.write_bytes(original.encode("utf-8"))
        changes = module.update(path, now=NOW, fetch=_fetcher({"wreq": _payload(newest="0.13.2")}))
        assert changes == [("wreq", "0.13.1", "0.13.2")]
        expected = original.replace("wreq>=0.13.1", "wreq>=0.13.2")
        assert path.read_bytes() == expected.encode("utf-8")


def main() -> None:
    """Run every check in this file."""
    for name, check in list(globals().items()):
        if name.startswith("test_") and callable(check):
            check()
            print(f"ok {name}")
    print("Update checks passed.")


if __name__ == "__main__":
    main()
