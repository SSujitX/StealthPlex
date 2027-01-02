"""Scrapling worker process; runs StealthyFetcher in an isolated subprocess."""

from __future__ import annotations

import base64
import json
import sys
from typing import Any

RESULT_PREFIX = "STEALTHPLEX_RESULT "


def _normalize_headers(headers: Any) -> dict[str, str]:
    """Convert a headers mapping to a plain str dict."""
    if headers is None or not hasattr(headers, "items"):
        return {}
    return {str(k): str(v) for k, v in headers.items()}


def _field(item: Any, key: str) -> Any:
    """Read one field from a cookie dict or object."""
    return item.get(key) if isinstance(item, dict) else getattr(item, key, None)


def _serialize_cookies(raw: Any) -> list[dict[str, Any]]:
    """Convert Scrapling response cookies into JSON-safe dicts keeping domain."""
    found: list[dict[str, Any]] = []
    for item in raw or ():
        name = _field(item, "name")
        domain = _field(item, "domain")
        if not name or not domain:
            continue
        expires = _field(item, "expires")
        if expires is None:
            expires = _field(item, "expiry")
        found.append(
            {
                "name": str(name),
                "value": str(_field(item, "value") or ""),
                "domain": str(domain),
                "path": str(_field(item, "path") or "/"),
                "secure": bool(_field(item, "secure")),
                "expires": float(expires) if expires and float(expires) > 0 else None,
            }
        )
    return found


def _extract_identity(request_headers: Any) -> dict[str, Any] | None:
    """Read user-agent and sec-ch-ua headers the browser really sent."""
    sent = {k.lower(): v for k, v in _normalize_headers(request_headers).items()}
    if "user-agent" not in sent:
        return None
    hints = {k: v for k, v in sent.items() if k.startswith("sec-ch-ua")}
    return {"user_agent": sent["user-agent"], "headers": hints}


def _run(job: dict[str, Any]) -> dict[str, Any]:
    """Open one page in Scrapling StealthyFetcher and return the response."""
    from scrapling.fetchers import StealthyFetcher

    options: dict[str, Any] = {
        "headless": bool(job.get("headless", True)),
        "solve_cloudflare": bool(job.get("solve_cloudflare", True)),
        "real_chrome": bool(job.get("real_chrome", False)),
        "extra_flags": list(job.get("extra_flags") or ()),
        "timeout": int(job["timeout_ms"]),
        "cookies": list(job.get("cookies") or ()),
    }
    if job.get("proxy"):
        options["proxy"] = job["proxy"]
    upstream = StealthyFetcher.fetch(str(job["url"]), **options)
    body: bytes = upstream.body or b""
    encoding: str = getattr(upstream, "encoding", None) or "utf-8"
    return {
        "ok": True,
        "status": int(upstream.status),
        "url": str(upstream.url),
        "headers": _normalize_headers(upstream.headers),
        "body_b64": base64.b64encode(body).decode("ascii"),
        "encoding": encoding,
        "cookies": _serialize_cookies(upstream.cookies),
        "identity": _extract_identity(upstream.request_headers),
    }


def main() -> int:
    """Read one JSON job from stdin and write one result line to stdout."""
    output, sys.stdout = sys.stdout, sys.stderr
    try:
        result = _run(json.loads(sys.stdin.buffer.read()))
    except Exception as exc:
        result = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    output.write(f"\n{RESULT_PREFIX}{json.dumps(result)}\n")
    output.flush()
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
