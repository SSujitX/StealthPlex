from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

BlockKind = Literal["challenge", "captcha", "denied", "ip_ban", "rate_limit"]
NextStep = Literal["browser", "next_engine", "new_ip", "wait"]

_NEXT_STEP: dict[BlockKind, NextStep] = {
    "challenge": "browser",
    "captcha": "browser",
    "denied": "next_engine",
    "ip_ban": "new_ip",
    "rate_limit": "wait",
}


@dataclass(frozen=True, slots=True)
class Block:
    """Why a site refused the request; vendor is "unknown" when it cannot be named."""

    vendor: str
    kind: BlockKind
    code: str | None = None
    retry_after: float | None = None

    @property
    def next_step(self) -> NextStep:
        """What can fix this block: a browser, another engine, another IP or a pause."""
        return _NEXT_STEP[self.kind]

    def __str__(self) -> str:
        """Short text such as ``cloudflare ip_ban 1006``."""
        return " ".join(part for part in (self.vendor, self.kind, self.code) if part)
