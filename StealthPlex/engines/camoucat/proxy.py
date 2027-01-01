"""Bound Camoucat module proxy exposing the upstream API in the current env."""

from __future__ import annotations

from importlib import metadata as _metadata
from types import ModuleType
from typing import Any

from StealthPlex.engines.camoucat._docs import PROXY_CLASS
from StealthPlex.engines.camoucat.engine import is_valid_camoucat_version
from StealthPlex.types import EngineId

_PUBLIC = (
    "Camoucat",
    "AsyncCamoucat",
    "NewBrowser",
    "NewContext",
    "AsyncNewBrowser",
    "AsyncNewContext",
    "launch_options",
    "DefaultAddons",
    "Managed",
    "Camera",
    "camera",
    "ProxyDimension",
    "ProxyNetwork",
    "ProxyProvider",
    "ProxyType",
    "Camoufox",
    "AsyncCamoufox",
)

_SUBMODULES = (
    "sync_api",
    "async_api",
    "pkgman",
    "utils",
    "fingerprints",
    "humanize",
    "server",
    "exceptions",
)


def _pkg() -> tuple[ModuleType, str]:
    """Import real camoucat (>= 0.5) in the current environment."""
    try:
        version = _metadata.version("camoucat")
    except _metadata.PackageNotFoundError as exc:
        raise ImportError("camoucat is not installed in the current environment") from exc
    if not is_valid_camoucat_version(version):
        raise ImportError(
            f"camoucat {version} is a placeholder; install camoucat>=0.5.13"
        )
    import camoucat

    return camoucat, version


class CamoucatProxy:
    """Camoucat module proxy; hover ``fetch`` after ``Fetch(engine=\"camoucat\")``."""

    __doc__ = PROXY_CLASS

    def __init__(self) -> None:
        """Bind camoucat API; requires real camoucat>=0.5 in the current env."""
        mod, version = _pkg()
        object.__setattr__(self, "_module", mod)
        object.__setattr__(self, "__version__", version)
        for name in _PUBLIC:
            if hasattr(mod, name):
                object.__setattr__(self, name, getattr(mod, name))
        for sub in _SUBMODULES:
            if hasattr(mod, sub):
                object.__setattr__(self, sub, getattr(mod, sub))

    def __getattr__(self, name: str) -> Any:
        """Delegate unknown attribute lookups to the underlying camoucat module."""
        return getattr(object.__getattribute__(self, "_module"), name)

    @property
    def id(self) -> EngineId:
        """Return engine identifier camoucat."""
        return "camoucat"

    def installed(self) -> bool:
        """Return True when real camoucat (>= 0.5) is importable here."""
        try:
            _pkg()
            return True
        except ImportError:
            return False
