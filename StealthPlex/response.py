from __future__ import annotations

import json as _json_mod
from dataclasses import dataclass, field
from typing import Any

from StealthPlex.blocks import Block
from StealthPlex.identity import Cookie, Identity
from StealthPlex.types import EngineId


@dataclass(frozen=True, slots=True)
class Response:
    """StealthPlex unified Response for fallback mode."""

    status_code: int
    headers: dict[str, str]
    content: bytes
    text: str
    url: str
    cookies: dict[str, str]
    engine: EngineId
    handle: Any
    attempts: tuple[str, ...] = field(default_factory=tuple)
    block: Block | None = None
    identity: Identity | None = field(default=None, repr=False)
    cookie_list: tuple[Cookie, ...] = field(default=(), repr=False)

    def json(self, **kwargs: Any) -> Any:
        """Parse response body as JSON."""
        try:
            return _json_mod.loads(self.text, **kwargs)
        except _json_mod.JSONDecodeError as exc:
            ctype = self.headers.get("content-type") or self.headers.get(
                "Content-Type", ""
            )
            raise ValueError(
                f"Response body is not JSON (status={self.status_code}, "
                f"content-type={ctype!r}, engine={self.engine!r})"
            ) from exc

    @property
    def ok(self) -> bool:
        """True if status_code < 400."""
        return self.status_code < 400

    @property
    def blocked(self) -> bool:
        """True if this is a block page, not the page you asked for; see ``block``."""
        return self.block is not None

    def __repr__(self) -> str:
        return (
            f"<Response [{self.status_code}] "
            f"engine={self.engine!r} "
            f"{f'blocked={str(self.block)!r} ' if self.block else ''}"
            f"attempts={len(self.attempts)}>"
        )
