"""The single actions of a request, so that one logic serves the sync and the async client."""

from __future__ import annotations

import asyncio
import threading
import time
from collections.abc import Callable, Generator
from contextvars import copy_context
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar

from StealthPlex.engines.base import Engine
from StealthPlex.processes import STOP
from StealthPlex.response import Response

_LOOK_AGAIN = 0.02

Result = TypeVar("Result")


class Step(Protocol):
    """One action that takes time; run() blocks, arun() lets the event loop go on."""

    def run(self) -> Any:
        """Do it in this thread."""
        ...

    async def arun(self) -> Any:
        """Do it without blocking the event loop."""
        ...


Flow = Generator[Step, Any, Result]


class Lock(Protocol):
    """What threading.Lock and threading.Semaphore have in common."""

    def acquire(self, blocking: bool = True) -> bool:
        """Take it, or return False when blocking is False and it is taken."""
        ...


@dataclass(frozen=True, slots=True)
class Send:
    """Send a request through one HTTP engine."""

    engine: Engine
    method: str
    url: str
    options: dict[str, Any]

    def run(self) -> Response:
        """Send it in this thread."""
        return self.engine.request(self.method, self.url, **self.options)

    async def arun(self) -> Response:
        """Send it with the async client of the engine, or in a thread if it has none."""
        native = getattr(self.engine, "arequest", None)
        if native is None:
            return await in_thread(self.run)
        return await native(self.method, self.url, **self.options)


@dataclass(frozen=True, slots=True)
class Work:
    """Run a function that blocks, such as a visit with a browser."""

    function: Callable[[], Any]

    def run(self) -> Any:
        """Run it in this thread."""
        return self.function()

    async def arun(self) -> Any:
        """Run it in another thread."""
        return await in_thread(self.function)


@dataclass(frozen=True, slots=True)
class Pause:
    """Wait some seconds."""

    seconds: float

    def run(self) -> None:
        """Wait in this thread."""
        time.sleep(self.seconds)

    async def arun(self) -> None:
        """Wait while other tasks go on."""
        await asyncio.sleep(self.seconds)


@dataclass(frozen=True, slots=True)
class Take:
    """Wait for a lock; the caller releases it."""

    lock: Lock

    def run(self) -> None:
        """Wait in this thread."""
        self.lock.acquire()

    async def arun(self) -> None:
        """Look again and again, so that a cancelled task never holds the lock."""
        while not self.lock.acquire(blocking=False):
            await asyncio.sleep(_LOOK_AGAIN)


async def in_thread(function: Callable[[], Any]) -> Any:
    """Run a function in a thread; a cancelled task ends its browser before it goes on."""
    stop, context = threading.Event(), copy_context()
    context.run(STOP.set, stop)
    work = asyncio.get_running_loop().run_in_executor(None, context.run, function)
    try:
        return await asyncio.shield(work)
    except asyncio.CancelledError:
        stop.set()
        await asyncio.wait([work])
        if not work.cancelled():
            work.exception()
        raise


def run(flow: Flow[Result]) -> Result:
    """Run all steps in this thread and return the result."""
    try:
        step = next(flow)
        while True:
            try:
                answer = step.run()
            except BaseException as exc:
                step = flow.throw(exc)
            else:
                step = flow.send(answer)
    except StopIteration as done:
        return done.value


async def arun(flow: Flow[Result]) -> Result:
    """Run all steps in the event loop and return the result."""
    try:
        step = next(flow)
        while True:
            try:
                answer = await step.arun()
            except BaseException as exc:
                step = flow.throw(exc)
            else:
                step = flow.send(answer)
    except StopIteration as done:
        return done.value
