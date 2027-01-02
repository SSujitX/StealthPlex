"""The clients behind Fetch() and AsyncFetch()."""

from __future__ import annotations

from typing import Self, Unpack

from StealthPlex.options import RequestOptions
from StealthPlex.response import Response
from StealthPlex.router import Router
from StealthPlex.steps import arun, run


class FallbackClient(Router):
    """Gets pages and passes the checks of sites by itself.

    Usage::

        from StealthPlex import Fetch

        fetch = Fetch()
        page = fetch.get("https://protected-site.com")
        print(page.text)       # HTML
        print(page.json())     # JSON
        print(page.block)      # None, or why the site still refuses
    """

    def request(self, method: str, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Send one request with any method."""
        return run(self._flow(method, url, dict(options)))

    def get(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Get a page or JSON."""
        return self.request("GET", url, **options)

    def post(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Send a form (data=) or JSON (json=)."""
        return self.request("POST", url, **options)

    def put(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Replace something on the site."""
        return self.request("PUT", url, **options)

    def patch(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Change a part of something on the site."""
        return self.request("PATCH", url, **options)

    def delete(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Delete something on the site."""
        return self.request("DELETE", url, **options)

    def head(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Get only the status and the headers."""
        return self.request("HEAD", url, **options)

    def options(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Ask what the address allows."""
        return self.request("OPTIONS", url, **options)

    def close(self) -> None:
        """Close the connections; using the client again opens new ones."""
        for engine in self._forget_engines():
            getattr(engine, "close", lambda: None)()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


class AsyncFallbackClient(Router):
    """The async twin of FallbackClient, with the same settings and the same Response.

    Usage::

        from StealthPlex import AsyncFetch

        fetch = AsyncFetch()
        page = await fetch.get("https://protected-site.com")
    """

    async def request(self, method: str, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Send one request with any method."""
        return await arun(self._flow(method, url, dict(options)))

    async def get(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Get a page or JSON."""
        return await self.request("GET", url, **options)

    async def post(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Send a form (data=) or JSON (json=)."""
        return await self.request("POST", url, **options)

    async def put(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Replace something on the site."""
        return await self.request("PUT", url, **options)

    async def patch(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Change a part of something on the site."""
        return await self.request("PATCH", url, **options)

    async def delete(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Delete something on the site."""
        return await self.request("DELETE", url, **options)

    async def head(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Get only the status and the headers."""
        return await self.request("HEAD", url, **options)

    async def options(self, url: str, **options: Unpack[RequestOptions]) -> Response:
        """Ask what the address allows."""
        return await self.request("OPTIONS", url, **options)

    async def aclose(self) -> None:
        """Close the connections; using the client again opens new ones."""
        for engine in self._forget_engines():
            if close := getattr(engine, "aclose", None):
                await close()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()
