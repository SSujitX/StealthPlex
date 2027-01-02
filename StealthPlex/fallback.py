from __future__ import annotations

from StealthPlex.browsers import find_brave, without_display
from StealthPlex.detect import detect_block
from StealthPlex.response import Response
from StealthPlex.types import BROWSER_ENGINES, DEFAULT_FALLBACK, EngineId


def should_escalate(response: Response) -> bool:
    """True if response is a block page that another engine may get past."""
    block = detect_block(response)
    return block is not None and block.next_step in ("browser", "next_engine")


def default_order(headless: bool | None = None) -> tuple[EngineId, ...]:
    """Default engine order; on a Linux server only Brave in a window gets through well."""
    if not without_display():
        return DEFAULT_FALLBACK
    first: tuple[EngineId, ...] = ("camoucat",)
    if find_brave() and not headless:
        first = ("seleniumbase", "camoucat")
    fast = tuple(e for e in DEFAULT_FALLBACK if e not in BROWSER_ENGINES)
    rest = tuple(e for e in DEFAULT_FALLBACK if e in BROWSER_ENGINES and e not in first)
    return (*fast, *first, *rest)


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
