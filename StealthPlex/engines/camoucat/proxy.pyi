"""IDE stubs for Camoucat (install camoucat>=0.5.13 in the active venv)."""

from __future__ import annotations

from types import ModuleType
from typing import Any, Literal

HeadlessMode = bool | Literal["virtual", "virtual-gpu"] | None


class _SyncBrowserContextManager:
    """Synchronous Camoucat browser context manager."""

    def __init__(
        self,
        *,
        headless: HeadlessMode = None,
        proxy: dict[str, str] | None = None,
        geoip: bool | str | None = None,
        humanize: bool | dict[str, Any] | None = None,
        os: str | list[str] | None = None,
        locale: str | list[str] | None = None,
        block_images: bool | None = None,
        block_webrtc: bool | None = None,
        block_webgl: bool | None = None,
        persistent_context: bool | None = None,
        telemetry: bool | None = None,
        **kwargs: Any,
    ) -> None: ...

    def __enter__(self) -> Any: ...
    def __exit__(self, *args: Any) -> None: ...


class _AsyncBrowserContextManager:
    """Asynchronous Camoucat browser context manager."""

    def __init__(
        self,
        *,
        headless: HeadlessMode = None,
        proxy: dict[str, str] | None = None,
        geoip: bool | str | None = None,
        humanize: bool | dict[str, Any] | None = None,
        os: str | list[str] | None = None,
        locale: str | list[str] | None = None,
        block_images: bool | None = None,
        block_webrtc: bool | None = None,
        block_webgl: bool | None = None,
        persistent_context: bool | None = None,
        telemetry: bool | None = None,
        **kwargs: Any,
    ) -> None: ...

    async def __aenter__(self) -> Any: ...
    async def __aexit__(self, *args: Any) -> None: ...


class CamoucatProxy:
    """Camoucat — anti-detect Firefox Playwright launcher (same as ``import camoucat``)."""

    __version__: str
    Camoucat: type[_SyncBrowserContextManager]
    AsyncCamoucat: type[_AsyncBrowserContextManager]
    Camoufox: type[_SyncBrowserContextManager]
    AsyncCamoufox: type[_AsyncBrowserContextManager]
    DefaultAddons: Any
    Managed: Any
    Camera: Any
    ProxyDimension: Any
    ProxyNetwork: Any
    ProxyProvider: Any
    ProxyType: Any
    sync_api: ModuleType
    async_api: ModuleType
    pkgman: ModuleType
    utils: ModuleType
    fingerprints: ModuleType
    humanize: ModuleType
    server: ModuleType
    exceptions: ModuleType

    def NewBrowser(
        self,
        playwright: Any,
        *,
        headless: HeadlessMode = None,
        from_options: dict[str, Any] | None = None,
        persistent_context: bool | None = None,
        debug: bool | None = None,
        **kwargs: Any,
    ) -> Any: ...

    def NewContext(
        self,
        browser: Any,
        *,
        preset: dict[str, Any] | None = None,
        os: str | None = None,
        ff_version: str | None = None,
        webrtc_ip: str | None = None,
        proxy: dict[str, str] | None = None,
        geolocation: dict[str, float] | None = None,
        **context_kwargs: Any,
    ) -> Any: ...

    async def AsyncNewBrowser(
        self,
        playwright: Any,
        *,
        headless: HeadlessMode = None,
        from_options: dict[str, Any] | None = None,
        persistent_context: bool | None = None,
        debug: bool | None = None,
        **kwargs: Any,
    ) -> Any: ...

    async def AsyncNewContext(
        self,
        browser: Any,
        *,
        preset: dict[str, Any] | None = None,
        os: str | None = None,
        ff_version: str | None = None,
        webrtc_ip: str | None = None,
        proxy: dict[str, str] | None = None,
        geolocation: dict[str, float] | None = None,
        **context_kwargs: Any,
    ) -> Any: ...

    def launch_options(self, **kwargs: Any) -> dict[str, Any]: ...
    def camera(self, *args: Any, **kwargs: Any) -> Any: ...

    def __init__(self) -> None: ...
    def __getattr__(self, name: str) -> Any: ...

    @property
    def id(self) -> str: ...

    def installed(self) -> bool: ...
