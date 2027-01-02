#!/usr/bin/env python3
"""Raise the engines in pyproject.toml, and the version of Chrome, to the newest stable ones."""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

MIN_RELEASE_AGE = timedelta(hours=24)
# The newest Python 3.x in tests.yml; an engine may exclude later ones.
NEWEST_PYTHON = 14
PYPI_URL = "https://pypi.org/pypi/{name}/json"
# The release of Chrome that most computers get is the first one.
CHROME_URL = (
    "https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions/all/"
    "releases?filter=endtime=none&order_by=fraction%20desc&pageSize=1"
)
CHROME_FILE = Path("StealthPlex/chrome.py")
CHROME_LINE = re.compile(rb"(?m)^(CHROME_VERSION = )(\d+)")
TIMEOUT = 20.0
FINAL_VERSION = re.compile(r"^(\d+(?:\.\d+)*)(?:\.post(\d+))?$")
REQUIREMENT = re.compile(
    r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*>=\s*"
    r"(?P<version>\d+(?:\.\d+)*(?:\.post\d+)?)\s*(?:;.*)?$"
)


class UpdateError(Exception):
    """A clear failure while checking or updating the engine bounds."""


@dataclass(frozen=True)
class Bound:
    """One `name>=version` lower bound in the project dependencies."""

    name: str
    version: str
    start: int
    end: int


def _release_key(parts: tuple[int, ...]) -> tuple[int, ...]:
    """Drop trailing zero parts so 3.11 and 3.11.0 compare equal."""
    end = len(parts)
    while end > 1 and parts[end - 1] == 0:
        end -= 1
    return parts[:end]


def _final_key(version: str) -> tuple[tuple[int, ...], int] | None:
    """Return a sortable key for a final release, or None for pre-releases and others."""
    match = FINAL_VERSION.match(version.strip())
    if match is None:
        return None
    release = _release_key(tuple(int(part) for part in match.group(1).split(".")))
    post = int(match.group(2)) if match.group(2) is not None else -1
    return (release, post)


def _parse_spec(spec: str) -> list[tuple[str, tuple[int, ...], bool]]:
    """Parse a comma separated version specifier into comparison clauses."""
    clauses: list[tuple[str, tuple[int, ...], bool]] = []
    for raw in spec.split(","):
        token = raw.strip()
        if not token:
            continue
        match = re.match(r"^(>=|<=|==|!=|~=|>|<)?\s*v?(\d+(?:\.\d+)*)(\.\*)?$", token)
        if match is None:
            raise ValueError(f"unsupported version specifier: {token!r}")
        op = match.group(1) or "=="
        parts = tuple(int(part) for part in match.group(2).split("."))
        wildcard = match.group(3) is not None
        if wildcard and op not in ("==", "!="):
            raise ValueError(f"unsupported version specifier: {token!r}")
        if op == "~=":
            if len(parts) < 2:
                raise ValueError(f"unsupported compatible release: {token!r}")
            prefix = list(parts[:-1])
            prefix[-1] += 1
            clauses.append((">=", parts, False))
            clauses.append(("<", tuple(prefix), False))
        else:
            clauses.append((op, parts, wildcard))
    return clauses


def _satisfies(version: tuple[int, ...], clauses: list[tuple[str, tuple[int, ...], bool]]) -> bool:
    """True when a numeric version satisfies every clause."""
    key = _release_key(version)
    for op, target, wildcard in clauses:
        target_key = _release_key(target)
        if wildcard:
            matches = version[: len(target)] == target
            if op == "==" and not matches:
                return False
            if op == "!=" and matches:
                return False
            continue
        if op == ">=" and not key >= target_key:
            return False
        if op == ">" and not key > target_key:
            return False
        if op == "<=" and not key <= target_key:
            return False
        if op == "<" and not key < target_key:
            return False
        if op == "==" and not key == target_key:
            return False
        if op == "!=" and key == target_key:
            return False
    return True


def _allows_all_supported(candidate: str | None, project_requires: str) -> bool:
    """True when the candidate's requires-python allows every Python StealthPlex supports."""
    if not candidate or not candidate.strip():
        return True
    try:
        candidate_clauses = _parse_spec(candidate)
        project_clauses = _parse_spec(project_requires)
    except ValueError:
        return False
    # The first and a late patch version of every Python.
    tested = [(3, minor, patch) for minor in range(NEWEST_PYTHON + 1) for patch in (0, 99)]
    supported = [version for version in tested if _satisfies(version, project_clauses)]
    return all(_satisfies(version, candidate_clauses) for version in supported)


def _upload_time(file_info: dict[str, Any]) -> datetime | None:
    """Read the upload time of one PyPI file as an aware UTC datetime."""
    raw = file_info.get("upload_time_iso_8601")
    if isinstance(raw, str) and raw:
        text = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    seconds = file_info.get("upload_time")
    if isinstance(seconds, (int, float)):
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    return None


def _newest_version(
    name: str,
    data: dict[str, Any],
    project_requires: str,
    now: datetime,
    min_age: timedelta = MIN_RELEASE_AGE,
) -> str | None:
    """Pick the newest final, old enough, non-yanked release that allows all our Pythons."""
    releases = data.get("releases")
    if not isinstance(releases, dict):
        raise UpdateError(f"{name}: PyPI answer has no releases")
    best_key: tuple[tuple[int, ...], int] | None = None
    best_version: str | None = None
    for raw_version, files in releases.items():
        key = _final_key(raw_version)
        if key is None or not isinstance(files, list) or not files:
            continue
        usable = [f for f in files if isinstance(f, dict) and not f.get("yanked")]
        if not usable:
            continue
        allowed = True
        old_enough = True
        for file_info in usable:
            if not _allows_all_supported(file_info.get("requires_python"), project_requires):
                allowed = False
                break
            uploaded = _upload_time(file_info)
            if uploaded is None or now - uploaded < min_age:
                old_enough = False
                break
        if not allowed or not old_enough:
            continue
        if best_key is None or key > best_key:
            best_key = key
            best_version = raw_version.strip()
    return best_version


def _pypi_url(name: str) -> str:
    """Build the JSON API URL for one package name."""
    return PYPI_URL.format(name=urllib.parse.quote(name))


def _get_json(url: str) -> dict[str, Any]:
    """Download and decode one PyPI JSON answer."""
    try:
        with urlopen(url, timeout=TIMEOUT) as response:
            raw = response.read()
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        raise UpdateError(f"cannot read {url}: {exc}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdateError(f"PyPI returned invalid JSON from {url}: {exc}") from exc
    if not isinstance(data, dict):
        raise UpdateError(f"PyPI returned an unexpected answer from {url}")
    return data


def _quoted_spans(line: str) -> list[tuple[int, int, str]]:
    """Return the start, end and text of every quoted string before a comment."""
    spans: list[tuple[int, int, str]] = []
    index = 0
    length = len(line)
    while index < length:
        char = line[index]
        if char == "#":
            break
        if char in "\"'":
            quote = char
            start = index + 1
            cursor = start
            while cursor < length and line[cursor] != quote:
                if line[cursor] == "\\":
                    cursor += 1
                cursor += 1
            if cursor >= length:
                break
            spans.append((start, cursor, line[start:cursor]))
            index = cursor + 1
        else:
            index += 1
    return spans


def _outside_strings(line: str) -> str:
    """Return the code characters of a line without quoted text or a comment."""
    chars: list[str] = []
    index = 0
    length = len(line)
    while index < length:
        char = line[index]
        if char == "#":
            break
        if char in "\"'":
            quote = char
            index += 1
            while index < length and line[index] != quote:
                if line[index] == "\\":
                    index += 1
                index += 1
            index += 1
        else:
            chars.append(char)
            index += 1
    return "".join(chars)


def _project_text(text: str) -> tuple[str, int, list[str]]:
    """Return the [project] section text, its offset and its lines."""
    lines = text.splitlines(keepends=True)
    offset = 0
    start = -1
    end = len(text)
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            if start >= 0 and stripped == "[project]":
                start = offset
            elif start >= 0 and stripped != "[project]":
                end = offset
                break
            elif stripped == "[project]" and start < 0:
                start = offset
        offset += len(line)
    if start < 0:
        raise UpdateError("pyproject.toml has no [project] section")
    section = text[start:end]
    return section, start, section.splitlines(keepends=True)


def _find_requires_python(text: str) -> str:
    """Read requires-python from the [project] section."""
    section, _, _ = _project_text(text)
    match = re.search(r'(?m)^\s*requires-python\s*=\s*["\']([^"\']+)["\']', section)
    if match is None:
        raise UpdateError("pyproject.toml has no [project] requires-python")
    return match.group(1)


def _find_bounds(text: str) -> list[Bound]:
    """Find every `name>=version` dependency bound in [project] dependencies."""
    _, section_start, lines = _project_text(text)
    bounds: list[Bound] = []
    in_dependencies = False
    line_offset = section_start
    for line in lines:
        if not in_dependencies:
            if re.match(r"^\s*dependencies\s*=\s*\[", line):
                in_dependencies = True
            else:
                line_offset += len(line)
                continue
        for start, end, content in _quoted_spans(line):
            match = REQUIREMENT.match(content)
            if match is None:
                continue
            version_start = start + match.start("version")
            version_end = start + match.end("version")
            bounds.append(
                Bound(
                    name=match.group("name"),
                    version=match.group("version"),
                    start=line_offset + version_start,
                    end=line_offset + version_end,
                )
            )
        if "]" in _outside_strings(line):
            in_dependencies = False
        line_offset += len(line)
    if not bounds:
        raise UpdateError("pyproject.toml has no engine lower bounds in [project] dependencies")
    return bounds


def update(
    path: Path,
    *,
    write: bool = True,
    now: datetime | None = None,
    fetch: Callable[[str], dict[str, Any]] | None = None,
) -> list[tuple[str, str, str]]:
    """Raise the bounds in one pyproject.toml and return the changed engines."""
    try:
        text = path.read_bytes().decode("utf-8")
    except OSError as exc:
        raise UpdateError(f"cannot read {path}: {exc}") from exc
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    project_requires = _find_requires_python(text)
    bounds = _find_bounds(text)
    loader = fetch or _get_json
    replacements: list[tuple[Bound, str]] = []
    for bound in bounds:
        data = loader(_pypi_url(bound.name))
        newest = _newest_version(bound.name, data, project_requires, moment)
        if newest is None:
            continue
        current_key = _final_key(bound.version)
        newest_key = _final_key(newest)
        if current_key is None or newest_key is None or newest_key <= current_key:
            continue
        replacements.append((bound, newest))
    updated: list[tuple[str, str, str]] = []
    for bound, newest in sorted(replacements, key=lambda item: item[0].start, reverse=True):
        updated.append((bound.name, bound.version, newest))
        text = text[: bound.start] + newest + text[bound.end :]
    updated.reverse()
    if write and replacements:
        try:
            path.write_bytes(text.encode("utf-8"))
        except OSError as exc:
            raise UpdateError(f"cannot write {path}: {exc}") from exc
    return updated


def all_newest(
    path: Path,
    *,
    now: datetime | None = None,
    fetch: Callable[[str], dict[str, Any]] | None = None,
) -> list[tuple[str, str, str]]:
    """Return the newest eligible release for every bound, including very young ones."""
    try:
        text = path.read_bytes().decode("utf-8")
    except OSError as exc:
        raise UpdateError(f"cannot read {path}: {exc}") from exc
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    project_requires = _find_requires_python(text)
    bounds = _find_bounds(text)
    loader = fetch or _get_json
    found: list[tuple[str, str, str]] = []
    for bound in bounds:
        data = loader(_pypi_url(bound.name))
        newest = _newest_version(
            bound.name, data, project_requires, moment, min_age=timedelta(0)
        )
        found.append((bound.name, bound.version, newest or bound.version))
    return found


def update_chrome(
    path: Path, *, write: bool = True, fetch: Callable[[str], dict[str, Any]] | None = None
) -> list[tuple[str, str, str]]:
    """Raise the version of Chrome that quick requests name; a lookup that fails can wait."""
    if not path.is_file():
        return []
    text = path.read_bytes()
    found = CHROME_LINE.search(text)
    if found is None:
        raise UpdateError(f"{path} has no CHROME_VERSION")
    old = int(found.group(2))
    try:
        new = int((fetch or _get_json)(CHROME_URL)["releases"][0]["version"].split(".")[0])
    except (UpdateError, LookupError, TypeError, ValueError, AttributeError) as exc:
        print(f"warning: the version of Chrome is unknown: {exc}", file=sys.stderr)
        return []
    if new <= old:
        return []
    if write:
        path.write_bytes(CHROME_LINE.sub(rb"\g<1>" + str(new).encode(), text, count=1))
    return [("Chrome", str(old), str(new))]


def main(argv: list[str] | None = None) -> int:
    """Run the update and print GITHUB_OUTPUT lines."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default="pyproject.toml", type=Path)
    parser.add_argument("--no-write", action="store_true", help="report only, keep the file")
    parser.add_argument(
        "--all", action="store_true", help="print the newest version of every engine"
    )
    args = parser.parse_args(argv)
    try:
        if args.all:
            found = all_newest(args.path)
            changed = any(old != new for _, old, new in found)
            summary = ", ".join(f"{name} {new}" for name, _, new in found)
        else:
            updated = update(args.path, write=not args.no_write)
            updated += update_chrome(args.path.parent / CHROME_FILE, write=not args.no_write)
            changed = bool(updated)
            summary = ", ".join(f"{name} {new}" for name, _, new in updated)
    except UpdateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"changed={'true' if changed else 'false'}")
    print(f"summary={summary}")
    return 0


def urlopen(url: str, timeout: float = TIMEOUT) -> Any:
    """Small wrapper so tests can replace the network call."""
    return urllib.request.urlopen(url, timeout=timeout)


if __name__ == "__main__":
    sys.exit(main())
