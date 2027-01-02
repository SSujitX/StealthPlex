"""Passes kept on disk, so that the next start of a program needs no browser."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, TypeVar

from StealthPlex.home import file_lock, stealthplex_home
from StealthPlex.identity import Cookie, Identity

# Cookies without an end, and those of sites that set a very late one, are tried this long.
_LONGEST = 24 * 3600.0
_MOST_SITES = 500
_MOST_PER_SITE = 20
_FORMAT = 2
_READ_LOCK = threading.Lock()
# Seconds to wait for another program that writes; a pass is not worth more.
_LONGEST_WAIT = 2.0
# The file as it was read last, and by what to see that it has changed since.
_LAST_READ: dict[Path, tuple[tuple[int, int, int], dict[str, Any]]] = {}

Places = set[tuple[str, bool]]
_T = TypeVar("_T")


def _places(entry: dict[str, Any]) -> Places:
    """Return the domains a saved pass counts for."""
    return {(cookie["domain"], cookie["host_only"]) for cookie in entry["cookies"]}


def _when_free(action: Callable[[], _T]) -> _T:
    """Do something with the file; Windows refuses for a moment while another program has it."""
    for pause in (0.01, 0.03, 0.1):
        try:
            return action()
        except PermissionError:
            time.sleep(pause)
    return action()


@dataclass(frozen=True, slots=True)
class SavedPass:
    """A pass from an earlier run with the cookies that prove it."""

    identity: Identity
    engine: str | None
    cookies: tuple[Cookie, ...]


class Passbook:
    """A small file, readable only by this user; every problem with it is ignored."""

    def __init__(self, path: Path | None = None) -> None:
        """Use the file below the home folder of StealthPlex, or another one."""
        self._path = path or stealthplex_home() / "passes.json"

    @staticmethod
    def _empty() -> dict[str, Any]:
        """Return a new book."""
        return {"format": _FORMAT, "salt": secrets.token_hex(16), "passes": {}}

    def _read(self) -> dict[str, Any]:
        """Return the content of the file; an empty book when it is missing or broken."""
        try:
            content = _when_free(self._path.read_bytes)
        except FileNotFoundError:
            return self._empty()
        with suppress(ValueError, KeyError, TypeError):
            book = json.loads(content)
            known = book["format"] == _FORMAT and isinstance(book["salt"], str)
            if known and isinstance(book["passes"], dict):
                return book
        return self._empty()

    @contextmanager
    def _alone(self) -> Iterator[None]:
        """Keep other threads and programs from changing the file meanwhile."""
        end = time.monotonic() + _LONGEST_WAIT

        def wait() -> None:
            if time.monotonic() > end:
                raise TimeoutError("another program keeps the saved passes locked")
            time.sleep(0.005)

        self._path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(self._path.with_name(f"{self._path.name}.lock"), wait):
            yield

    def _look(self) -> dict[str, Any]:
        """Return the content of the file for reading only; parse it again only if it changed."""
        stat = self._path.stat()
        stamp = (stat.st_mtime_ns, stat.st_size, stat.st_ino)
        last = _LAST_READ.get(self._path)
        if last is None or last[0] != stamp:
            last = _LAST_READ[self._path] = (stamp, self._read())
        return last[1]

    def _write(self, book: dict[str, Any]) -> None:
        """Replace the file in one step, without passes that are too old."""
        now = time.time()
        fresh: dict[str, list[dict[str, Any]]] = {}
        for key, entries in book["passes"].items():
            if alive := [entry for entry in entries if entry["until"] > now]:
                fresh[key] = alive[-_MOST_PER_SITE:]
        newest = sorted(fresh, key=lambda key: fresh[key][-1]["until"])[-_MOST_SITES:]
        book["passes"] = {key: fresh[key] for key in newest}
        new = self._path.with_name(f"{self._path.name}.{os.getpid()}.{secrets.token_hex(4)}")
        try:
            with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                json.dump(book, file)
            _when_free(lambda: os.replace(new, self._path))
        finally:
            with suppress(OSError):
                new.unlink()

    @staticmethod
    def _key(book: dict[str, Any], site: str, proxy: str | None) -> str:
        """Name a pass by its site and, unreadable, the proxy it was earned with."""
        way = hashlib.sha256(f"{book['salt']} {proxy}".encode()).hexdigest()[:20] if proxy else ""
        return f"{site} {way}".strip()

    def save(
        self,
        site: str,
        proxy: str | None,
        identity: Identity,
        engine: str | None,
        cookies: Iterable[Cookie],
    ) -> None:
        """Keep a pass of a site; it takes the place of older ones for the same domains."""
        kept, now = [asdict(cookie) for cookie in cookies], time.time()
        if not kept:
            return
        ends = [cookie["expires"] for cookie in kept if cookie["expires"]]
        entry = {
            "until": min([*ends, now + _LONGEST]),
            "identity": asdict(identity),
            "engine": engine,
            "cookies": kept,
        }
        with suppress(OSError), self._alone():
            # A book somebody has damaged must not stop new passes from being saved.
            for book in (self._read(), self._empty()):
                with suppress(ValueError, KeyError, TypeError, AttributeError):
                    key = self._key(book, site, proxy)
                    self._remove(book, key, _places(entry))
                    book["passes"].setdefault(key, []).append(entry)
                    self._write(book)
                    return

    @staticmethod
    def _remove(book: dict[str, Any], key: str, places: Places) -> bool:
        """Take the passes for these domains out of the book; False when there are none."""
        entries = book["passes"].get(key, [])
        kept = [entry for entry in entries if not places & _places(entry)]
        book["passes"][key] = kept
        return len(kept) != len(entries)

    def load(self, site: str, proxy: str | None) -> tuple[SavedPass, ...]:
        """Return the passes of a site that were earned with the same proxy."""
        with _READ_LOCK, suppress(OSError, ValueError, KeyError, TypeError, AttributeError):
            book = self._look()
            return tuple(
                SavedPass(
                    Identity(**entry["identity"]),
                    entry["engine"],
                    tuple(Cookie(**cookie) for cookie in entry["cookies"]),
                )
                for entry in book["passes"].get(self._key(book, site, proxy), ())
                if entry["until"] > time.time()
            )
        return ()

    def drop(self, site: str, proxy: str | None, places: Places) -> None:
        """Forget the passes for these domains, which the site no longer takes."""
        broken = (OSError, ValueError, KeyError, TypeError, AttributeError)
        with suppress(*broken), self._alone():
            book = self._read()
            if self._remove(book, self._key(book, site, proxy), places):
                self._write(book)
