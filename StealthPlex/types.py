from __future__ import annotations

from typing import Literal

EngineId = Literal[
    "wreq", "curl_cffi", "cloudscraper", "scrapling", "seleniumbase", "camoucat"
]
EngineKind = Literal["http", "browser"]

BROWSER_ENGINES: frozenset[str] = frozenset({"scrapling", "seleniumbase", "camoucat"})

DEFAULT_FALLBACK: tuple[EngineId, ...] = (
    "curl_cffi",
    "wreq",
    "seleniumbase",
    "scrapling",
    "camoucat",
)
