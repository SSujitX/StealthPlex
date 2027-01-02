"""The folder where StealthPlex keeps what it needs again."""

from __future__ import annotations

import os
from pathlib import Path


def stealthplex_home() -> Path:
    """Return StealthPlex state directory, honoring STEALTHPLEX_HOME."""
    override = os.environ.get("STEALTHPLEX_HOME", "").strip()
    if override:
        return Path(override).expanduser().absolute()
    return Path.home() / ".stealthplex"
