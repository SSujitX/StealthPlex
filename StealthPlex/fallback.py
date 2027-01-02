from __future__ import annotations

from StealthPlex.browsers import find_brave, has_chrome, without_display
from StealthPlex.detect import detect_block
from StealthPlex.response import Response
from StealthPlex.types import BROWSER_ENGINES, DEFAULT_FALLBACK, EngineId


def should_escalate(response: Response) -> bool:
    """True if response is a block page that another engine may get past."""
    block = detect_block(response)
    return block is not None and block.next_step in ("browser", "next_engine")


def default_order(headless: bool | None = None) -> tuple[EngineId, ...]:
    """Default engine order; on a Linux server only Brave in a window gets through well."""
    fast = tuple(e for e in DEFAULT_FALLBACK if e not in BROWSER_ENGINES)
    if without_display():
        # Scrapling never passed Cloudflare on a server and takes all its time to fail.
        brave_first = find_brave() and not headless
        pair = ("seleniumbase", "camoucat") if brave_first else ("camoucat", "seleniumbase")
        return (*fast, *pair)
    if has_chrome():
        return DEFAULT_FALLBACK
    return tuple(e for e in DEFAULT_FALLBACK if e != "scrapling")


def resolve_fallback_chain(
    *,
    use_default: bool,
    explicit: list[EngineId] | None,
    installed: tuple[EngineId, ...],
    headless: bool | None = None,
) -> tuple[EngineId, ...]:
    """Ordered engine ids for fallback."""
    if explicit is not None:
        source = tuple(explicit)
    elif use_default:
        source = default_order(headless)
    else:
        return ()
    ok = set(installed)
    return tuple(e for e in source if e in ok)
