"""Docstrings and metadata helpers for the Camoucat engine proxy."""

from __future__ import annotations

from StealthPlex.engines.docs import ENGINE_INFO, proxy_doc

_INFO = ENGINE_INFO.get("camoucat")
CAMOUCAT_GITHUB = _INFO.github if _INFO is not None else "https://github.com/daijro/camoucat"

PROXY_CLASS = f"""Camoucat — Firefox-based Playwright browser launcher.

Exposes the upstream camoucat API (Camoucat, AsyncCamoucat, NewBrowser, NewContext,
launch_options). Requires camoucat>=0.5.13 in the active Python environment.
For isolated fallback execution, run: python -m StealthPlex install camoucat
Docs: {CAMOUCAT_GITHUB}
"""

CLIENT_CAMOUCAT = proxy_doc("camoucat") if _INFO is not None else PROXY_CLASS
