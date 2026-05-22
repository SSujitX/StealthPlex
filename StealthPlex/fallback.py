from __future__ import annotations

from StealthPlex.response import Response
from StealthPlex.types import DEFAULT_FALLBACK, EngineId

_BLOCKED = frozenset({401, 403, 429, 503})

_BLOCKED_BODY = (
    "cf-browser-verification",
    "cloudflare challenge",
    "cloudflare ray id",
    "just a moment",
    "attention required",
    "access denied",
    "verify you are human",
)

_BLOCKED_URL = (
    "/cdn-cgi/challenge-platform/",
    "__cf_chl",
    "error_code=403",
)


def should_escalate(response: Response) -> bool:
    """True if response looks blocked."""
    if response.status_code in _BLOCKED:
        return True
    body = response.text.lower()
    url = response.url.lower()
    if any(p in url for p in _BLOCKED_URL):
        return True
    return any(m in body for m in _BLOCKED_BODY)


def resolve_fallback_chain(
    *,
    use_default: bool,
    explicit: list[EngineId] | None,
    installed: tuple[EngineId, ...],
) -> tuple[EngineId, ...]:
    """Ordered engine ids for fallback."""
    if explicit is not None:
        source = tuple(explicit)
    elif use_default:
        source = DEFAULT_FALLBACK
    else:
        return ()
    ok = set(installed)
    return tuple(e for e in source if e in ok)
