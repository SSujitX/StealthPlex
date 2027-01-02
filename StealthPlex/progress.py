"""Terminal and log progress output for StealthPlex browser setup and fetches."""

from __future__ import annotations

import os
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from typing import Any, TextIO

_GLOBAL_LOCK = threading.RLock()
_ACTIVE_HUB: _RichHub | None = None
_QUIET_VALUES = frozenset({"1", "true", "yes"})


def _is_quiet() -> bool:
    """Return True when STEALTHPLEX_QUIET disables all messages."""
    return os.environ.get("STEALTHPLEX_QUIET", "").strip().lower() in _QUIET_VALUES


def _no_color() -> bool:
    """Return True when the NO_COLOR environment variable requests plain output."""
    return bool(os.environ.get("NO_COLOR"))


def _stream_encoding(stream: Any) -> str:
    """Return the encoding name of stream, falling back to ASCII."""
    encoding = getattr(stream, "encoding", None)
    return encoding if isinstance(encoding, str) and encoding else "ascii"


def _can_encode(stream: Any, sample: str) -> bool:
    """Return True if sample can be encoded cleanly by stream's codec."""
    try:
        sample.encode(_stream_encoding(stream))
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def _safe_text(text: str, encoding: str) -> str:
    """Replace any characters that cannot be encoded in encoding."""
    try:
        return text.encode(encoding, errors="replace").decode(encoding, errors="replace")
    except LookupError:
        return text.encode("ascii", errors="replace").decode("ascii")


def _is_writable_stream(stream: Any) -> bool:
    """Return True when stream looks open and exposes write()."""
    if stream is None:
        return False
    try:
        if getattr(stream, "closed", False):
            return False
        return callable(getattr(stream, "write", None))
    except Exception:
        return False


def _is_tty(stream: Any) -> bool:
    """Return True if stream is an open interactive terminal."""
    if not _is_writable_stream(stream):
        return False
    try:
        return bool(stream.isatty())
    except Exception:
        return False


def _signs(stream: Any) -> tuple[str, str]:
    """Return (success_mark, fail_mark) safe for stream's encoding."""
    if _can_encode(stream, "✓✗"):
        return ("✓", "✗")
    return ("[ok]", "[x]")


def _format_duration(seconds: float) -> str:
    """Format elapsed seconds to one decimal place."""
    return f"{max(0.0, seconds):.1f} s"


def _format_mb(num_bytes: int) -> str:
    """Format a byte count in megabytes to one decimal place."""
    return f"{max(0, num_bytes) / 1_000_000:.1f} MB"


def _write_plain(stream: Any, line: str) -> None:
    """Write a single sanitized line to stream without ever raising."""
    if not _is_writable_stream(stream):
        return
    try:
        safe = _safe_text(line, _stream_encoding(stream))
        stream.write(f"{safe}\n")
        flush = getattr(stream, "flush", None)
        if callable(flush):
            flush()
    except Exception:
        return


class _SafeStream:
    """Stream proxy that prevents UnicodeEncodeError and write failures inside Rich."""

    def __init__(self, wrapped: Any) -> None:
        """Wrap an underlying text stream."""
        self._wrapped = wrapped

    @property
    def encoding(self) -> str:
        """Return wrapped stream encoding."""
        return _stream_encoding(self._wrapped)

    @property
    def closed(self) -> bool:
        """Return whether the wrapped stream is closed."""
        try:
            return bool(getattr(self._wrapped, "closed", False))
        except Exception:
            return True

    def isatty(self) -> bool:
        """Return whether the wrapped stream is a terminal."""
        return _is_tty(self._wrapped)

    def write(self, data: str) -> int:
        """Write text, falling back to codec-safe replacement on encode errors."""
        try:
            return int(self._wrapped.write(data))
        except UnicodeEncodeError:
            safe = _safe_text(data, self.encoding)
            with suppress(Exception):
                return int(self._wrapped.write(safe))
            return 0
        except Exception:
            return 0

    def flush(self) -> None:
        """Flush the wrapped stream, ignoring stream errors."""
        with suppress(Exception):
            flush = getattr(self._wrapped, "flush", None)
            if callable(flush):
                flush()


class _RichHub:
    """Shared Rich Live display coordinating concurrent steps and downloads on one stream."""

    def __init__(self, stream: Any) -> None:
        """Lazily import Rich and prepare shared progress groups for stream."""
        from rich.console import Console, Group
        from rich.live import Live
        from rich.progress import (
            BarColumn,
            FileSizeColumn,
            Progress,
            ProgressColumn,
            SpinnerColumn,
            TaskProgressColumn,
            TextColumn,
            TimeRemainingColumn,
            TotalFileSizeColumn,
            TransferSpeedColumn,
        )
        from rich.text import Text

        class _ElapsedSecondsColumn(ProgressColumn):
            """Render task elapsed time in seconds."""

            def render(self, task: Any) -> Any:
                """Format elapsed seconds for one Rich progress task."""
                elapsed = task.elapsed if task.elapsed is not None else 0.0
                return Text(_format_duration(elapsed), style="dim")

        self.stream = stream
        self._safe = _SafeStream(stream)
        self._no_color = _no_color()
        self.console = Console(
            file=self._safe,  # type: ignore[arg-type]
            force_terminal=True,
            no_color=self._no_color,
            highlight=False,
            soft_wrap=True,
            safe_box=True,
        )
        spinner = "dots" if _can_encode(stream, "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏") else "line"
        self.steps = Progress(
            SpinnerColumn(spinner_name=spinner),
            TextColumn("{task.description}"),
            _ElapsedSecondsColumn(),
            console=self.console,
            transient=True,
        )
        self.downloads = Progress(
            TextColumn("{task.description}"),
            BarColumn(bar_width=28),
            TaskProgressColumn(),
            FileSizeColumn(),
            TextColumn("/"),
            TotalFileSizeColumn(),
            TransferSpeedColumn(),
            TimeRemainingColumn(),
            console=self.console,
            transient=True,
        )
        self.live = Live(
            Group(self.steps, self.downloads),
            console=self.console,
            transient=True,
            refresh_per_second=10,
        )
        self.active = 0
        self.started = False

    def acquire_live(self) -> None:
        """Increment active count and start Rich Live when moving from zero."""
        self.active += 1
        if not self.started:
            with suppress(Exception):
                self.live.start()
                self.started = True

    def release_live(self) -> None:
        """Decrement active count and stop Rich Live when no tasks remain."""
        self.active = max(0, self.active - 1)
        if self.active == 0 and self.started:
            with suppress(Exception):
                self.live.stop()
            self.started = False

    def print_line(self, text: str, *, style: str | None = None) -> None:
        """Print one completed status line cleanly above any live progress."""
        safe = _safe_text(text, self._safe.encoding)
        with suppress(Exception):
            target = self.live.console if self.started else self.console
            if style and not self._no_color:
                target.print(safe, style=style, markup=False)
            else:
                target.print(safe, markup=False)


def _acquire_hub(stream: Any) -> _RichHub | None:
    """Return a shared Rich hub for stream under _GLOBAL_LOCK, or None on error."""
    global _ACTIVE_HUB
    try:
        if _ACTIVE_HUB is None or _ACTIVE_HUB.stream is not stream:
            if _ACTIVE_HUB is not None and _ACTIVE_HUB.started:
                with suppress(Exception):
                    _ACTIVE_HUB.live.stop()
            _ACTIVE_HUB = _RichHub(stream)
        return _ACTIVE_HUB
    except Exception:
        return None


def _release_hub_if_idle(hub: _RichHub) -> None:
    """Clear the global Rich hub reference once no tasks are active."""
    global _ACTIVE_HUB
    hub.release_live()
    if hub.active == 0 and _ACTIVE_HUB is hub:
        _ACTIVE_HUB = None


def _clear_idle_hub(hub: _RichHub) -> None:
    """Drop an unstarted Rich hub so later NO_COLOR or stream changes take effect."""
    global _ACTIVE_HUB
    if hub.active == 0 and _ACTIVE_HUB is hub:
        _ACTIVE_HUB = None


class StepHandle:
    """Mutable result handle yielded by Messages.step()."""

    def __init__(self, initial: str) -> None:
        """Initialize handle with default step description."""
        self._initial = initial
        self._done_text: str | None = None
        self._failed_text: str | None = None

    def done(self, text: str) -> None:
        """Override the final line text when the step succeeds."""
        self._done_text = text

    def failed(self, text: str) -> None:
        """Override the final line text when the step fails."""
        self._failed_text = text


class Messages:
    """Progress and status reporter writing only to stderr and never failing callers."""

    def __init__(
        self,
        enabled: bool | None = None,
        *,
        stream: TextIO | None = None,
    ) -> None:
        """Configure output mode: None=automatic, True=always, False=never."""
        self._enabled = enabled
        self._custom_stream = stream

    def _stream(self) -> Any:
        """Return target error stream (custom stream or current sys.stderr)."""
        return self._custom_stream if self._custom_stream is not None else sys.stderr

    def _mode(self) -> tuple[str, Any]:
        """Return ('off' | 'plain' | 'tty', stream) for the current environment."""
        if self._enabled is False or _is_quiet():
            return ("off", None)
        stream = self._stream()
        if not _is_writable_stream(stream):
            return ("off", None)
        if _is_tty(stream):
            return ("tty", stream)
        return ("plain", stream)

    def say(self, text: str, *, important: bool = True) -> None:
        """Write one informational status line to stderr."""
        mode, stream = self._mode()
        if mode == "off":
            return
        if mode == "plain" and self._enabled is None and not important:
            return
        with _GLOBAL_LOCK:
            if mode == "tty":
                hub = _acquire_hub(stream)
                if hub is not None:
                    hub.print_line(text)
                    _clear_idle_hub(hub)
                    return
            _write_plain(stream, text)

    @contextmanager
    def step(self, text: str, *, important: bool = False) -> Iterator[StepHandle]:
        """Run a timed step with a spinner in a terminal or plain lines in logs."""
        handle = StepHandle(text)
        mode, stream = self._mode()
        if mode == "off" or (mode == "plain" and self._enabled is None and not important):
            yield handle
            return

        started = time.monotonic()
        if mode == "tty":
            hub: _RichHub | None = None
            task_id: Any = None
            with _GLOBAL_LOCK:
                hub = _acquire_hub(stream)
                if hub is not None:
                    with suppress(Exception):
                        safe_desc = _safe_text(text, hub._safe.encoding)
                        task_id = hub.steps.add_task(safe_desc, total=None)
                        hub.acquire_live()
            failed = False
            try:
                yield handle
            except BaseException:
                failed = True
                raise
            finally:
                elapsed = _format_duration(time.monotonic() - started)
                ok_sign, fail_sign = _signs(stream)
                final = (handle._failed_text if failed else handle._done_text) or text
                sign = fail_sign if failed else ok_sign
                style = "red" if failed else "green"
                line = f"{sign} {final}  {elapsed}"
                with _GLOBAL_LOCK:
                    if hub is not None:
                        if task_id is not None:
                            with suppress(Exception):
                                hub.steps.remove_task(task_id)
                        hub.print_line(line, style=style)
                        _release_hub_if_idle(hub)
                    else:
                        _write_plain(stream, line)
            return

        with _GLOBAL_LOCK:
            _write_plain(stream, text)
        failed = False
        try:
            yield handle
        except BaseException:
            failed = True
            raise
        finally:
            elapsed = _format_duration(time.monotonic() - started)
            ok_sign, fail_sign = _signs(stream)
            final = (handle._failed_text if failed else handle._done_text) or text
            sign = fail_sign if failed else ok_sign
            with _GLOBAL_LOCK:
                _write_plain(stream, f"{sign} {final}  {elapsed}")

    @contextmanager
    def download(
        self,
        label: str,
        total_bytes: int | None,
    ) -> Iterator[Callable[[int], None]]:
        """Track a streaming download with a terminal bar or 25% milestone lines."""
        mode, stream = self._mode()
        if mode == "off":
            yield _noop_advance
            return

        total = total_bytes if total_bytes is not None and total_bytes > 0 else None
        started = time.monotonic()
        done_bytes = 0

        if mode == "tty":
            hub: _RichHub | None = None
            task_id: Any = None
            with _GLOBAL_LOCK:
                hub = _acquire_hub(stream)
                if hub is not None:
                    with suppress(Exception):
                        safe_label = _safe_text(label, hub._safe.encoding)
                        task_id = hub.downloads.add_task(safe_label, total=total)
                        hub.acquire_live()

            def _advance_tty(count: int) -> None:
                """Advance the active Rich download bar by count bytes."""
                nonlocal done_bytes
                if count <= 0:
                    return
                done_bytes += count
                if hub is not None and task_id is not None:
                    with _GLOBAL_LOCK, suppress(Exception):
                        hub.downloads.update(task_id, advance=count)

            failed = False
            try:
                yield _advance_tty
            except BaseException:
                failed = True
                raise
            finally:
                elapsed = _format_duration(time.monotonic() - started)
                ok_sign, fail_sign = _signs(stream)
                sign = fail_sign if failed else ok_sign
                style = "red" if failed else "green"
                size_part = f" ({_format_mb(done_bytes)})" if done_bytes > 0 else ""
                line = f"{sign} {label}{size_part}  {elapsed}"
                with _GLOBAL_LOCK:
                    if hub is not None:
                        if task_id is not None:
                            with suppress(Exception):
                                hub.downloads.remove_task(task_id)
                        hub.print_line(line, style=style)
                        _release_hub_if_idle(hub)
                    else:
                        _write_plain(stream, line)
            return

        start_line = f"{label} ({_format_mb(total)})" if total is not None else label
        with _GLOBAL_LOCK:
            _write_plain(stream, start_line)

        last_mark = 0

        def _advance_plain(count: int) -> None:
            """Advance plain-mode byte counter and log each 25% milestone."""
            nonlocal done_bytes, last_mark
            if count <= 0:
                return
            done_bytes += count
            if total is None:
                return
            pct = min(100, (done_bytes * 100) // total)
            bucket = (pct // 25) * 25
            if 25 <= bucket <= 75 and bucket > last_mark:
                last_mark = bucket
                progress = f"{label}: {bucket}% ({_format_mb(done_bytes)} / {_format_mb(total)})"
                with _GLOBAL_LOCK:
                    _write_plain(stream, progress)

        failed = False
        try:
            yield _advance_plain
        except BaseException:
            failed = True
            raise
        finally:
            elapsed = _format_duration(time.monotonic() - started)
            ok_sign, fail_sign = _signs(stream)
            sign = fail_sign if failed else ok_sign
            size_part = f" ({_format_mb(done_bytes)})" if done_bytes > 0 else ""
            with _GLOBAL_LOCK:
                _write_plain(stream, f"{sign} {label}{size_part}  {elapsed}")


def _noop_advance(_count: int) -> None:
    """Ignore progress increments when output is disabled."""
    return
