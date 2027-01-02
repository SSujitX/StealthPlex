from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class Cookie:
    """One cookie with its scope; host_only is True when the site set no Domain."""

    name: str
    value: str
    domain: str
    path: str = "/"
    secure: bool = False
    expires: float | None = None
    host_only: bool = False


@dataclass(frozen=True, slots=True)
class Identity:
    """Browser identity that earned a pass; HTTP engines must send the same one."""

    user_agent: str
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, ...]:
        """Return all that tells browsers apart; Brave and Chrome share one user agent."""
        return (self.user_agent, *(f"{k}: {v}" for k, v in sorted(self.headers.items())))

    @property
    def is_brave(self) -> bool:
        """True if the client hints name Brave."""
        return '"Brave"' in self.headers.get("sec-ch-ua", "")

    @property
    def family(self) -> str:
        """Return "firefox" or "chrome", used to pick the matching TLS profile."""
        return "firefox" if "firefox/" in self.user_agent.lower() else "chrome"
