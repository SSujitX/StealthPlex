"""Passes kept on disk, so that the next start of a program needs no browser."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import threading
import time
from collections.abc import Iterable
from contextlib import suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from StealthPlex.home import stealthplex_home
from StealthPlex.identity import Cookie, Identity

# Cookies without an end, and those of sites that set a very late one, are tried this long.
_LONGEST = 24 * 3600.0
_MOST_PASSES = 500
_FILE_LOCK = threading.Lock()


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

    def _read(self) -> dict[str, Any]:
        """Return the content of the file; an empty book when it is missing or broken."""
        with suppress(OSError, ValueError):
            book = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(book["salt"], str) and isinstance(book["passes"], dict):
                return book
        return {"salt": secrets.token_hex(16), "passes": {}}

    def _write(self, book: dict[str, Any]) -> None:
        """Replace the file in one step, without passes that are too old."""
        now = time.time()
        fresh = {k: v for k, v in book["passes"].items() if v["until"] > now}
        newest = sorted(fresh, key=lambda key: fresh[key]["until"])[-_MOST_PASSES:]
        book["passes"] = {key: fresh[key] for key in newest}
        new = self._path.with_name(f"{self._path.name}.{os.getpid()}.{secrets.token_hex(4)}")
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as file:
                json.dump(book, file)
            os.replace(new, self._path)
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
        """Keep the pass of a site; it takes the place of an older one."""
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
        with _FILE_LOCK, suppress(OSError, ValueError, KeyError, TypeError):
            book = self._read()
            book["passes"][self._key(book, site, proxy)] = entry
            self._write(book)

    def load(self, site: str, proxy: str | None) -> SavedPass | None:
        """Return the pass of a site that was earned with the same proxy."""
        with _FILE_LOCK, suppress(OSError, ValueError, KeyError, TypeError):
            book = self._read()
            entry = book["passes"].get(self._key(book, site, proxy))
            if entry and entry["until"] > time.time():
                return SavedPass(
                    Identity(**entry["identity"]),
                    entry["engine"],
                    tuple(Cookie(**cookie) for cookie in entry["cookies"]),
                )
        return None

    def drop(self, site: str, proxy: str | None) -> None:
        """Forget a pass the site no longer takes."""
        with _FILE_LOCK, suppress(OSError, ValueError, KeyError, TypeError):
            book = self._read()
            if book["passes"].pop(self._key(book, site, proxy), None):
                self._write(book)
