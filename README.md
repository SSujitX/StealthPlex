<p align="center">
  <img
    src="https://github.com/SSujitX/StealthPlex/raw/master/stealthplex_logo.png"
    alt="StealthPlex Logo"
    width="150"
  />
</p>


# StealthPlex


**Stealth web scraping when basic HTTP gets blocked** — Cloudflare (Turnstile, interstitial), Akamai, Imperva, Datadome, and similar bot walls.

StealthPlex puts the best open-source tools behind one `Fetch()`: [curl_cffi](https://github.com/lexiforest/curl_cffi), [wreq](https://github.com/0x676e67/wreq-python), [SeleniumBase](https://github.com/seleniumbase/SeleniumBase), [Scrapling](https://github.com/D4Vinci/Scrapling) and [Camoucat](https://github.com/daijro/camoucat) (formerly Camoufox). It uses fast HTTP with a real browser fingerprint, and starts a browser only when the site asks for one.

```python
from StealthPlex import Fetch

fetch = Fetch()
resp = fetch.get("https://protected-site.com")
print(resp.text)      # HTML
print(resp.json())    # or JSON
print(resp.engine)    # which engine got the page
print(resp.block)     # None, or why the site still refuses
```

**How it picks an engine**

1. The request goes out over fast HTTP (`curl_cffi`, then `wreq`).
2. If the site blocks it, StealthPlex looks at *how*:

| Block | `resp.block.kind` | What happens |
|-------|-------------------|--------------|
| Cloudflare check or another browser check | `challenge`, `captcha` | One browser passes it |
| Request refused | `denied` | The next engine tries |
| IP address banned | `ip_ban` | Returned at once: only another IP helps, see `proxy` |
| Too many requests | `rate_limit` | Returned at once: wait `resp.block.retry_after` seconds |

3. After a browser has passed the check, its cookie and identity are kept. Further requests to that site go over fast HTTP again, also `POST`. A browser needs about 10 to 30 seconds, a request with a kept pass well under one.

Keep one `fetch` for many requests, otherwise every request has to pass the check again.

## Install

### 1. Installation

StealthPlex core has no default engine dependencies to remain lightweight. You must install at least one engine extra to perform requests.

#### Recommended: Install all engines

Using **uv**:
```bash
uv add StealthPlex --extra all
```

Using **pip**:
```bash
pip install "StealthPlex[all]"
```

#### Install individual engines

##### wreq (Rust TLS / HTTP2 Impersonation)
Using **uv**:
```bash
uv add StealthPlex --extra wreq
```

Using **pip**:
```bash
pip install "StealthPlex[wreq]"
```

##### curl_cffi (libcurl Impersonation)
Using **uv**:
```bash
uv add StealthPlex --extra curl_cffi
```

Using **pip**:
```bash
pip install "StealthPlex[curl_cffi]"
```

##### scrapling (Playwright-based Stealth Browser)
Using **uv**:
```bash
uv add StealthPlex --extra scrapling
```

Using **pip**:
```bash
pip install "StealthPlex[scrapling]"
```

##### seleniumbase (UC/CDP Mode Browser)
Using **uv**:
```bash
uv add StealthPlex --extra seleniumbase
```

Using **pip**:
```bash
pip install "StealthPlex[seleniumbase]"
```

##### camoucat (Stealth Firefox for servers)
Camoucat needs an older Playwright than Scrapling, so it gets its own environment. This command makes it and downloads the browser (about 1.75 GB, 6.5 GB of free space needed):
```bash
python -m StealthPlex install camoucat
```

##### cloudscraper (older, not in the default order)
Its last release on PyPI is from 2023 and it was made for older Cloudflare checks. It still works with `Fetch(engine="cloudscraper")`:
```bash
pip install "StealthPlex[cloudscraper]"
```

#### Browsers

SeleniumBase and Scrapling use the Google Chrome on your machine. On Linux, `Fetch()` lets SeleniumBase open [Brave](https://brave.com/linux/) when it is installed, because Cloudflare refuses Chrome on Linux servers. SeleniumBase also takes Brave when Chrome is missing, Scrapling can use its own Chromium then: `python -m StealthPlex install scrapling`. StealthPlex never downloads a browser during a request. `python -m StealthPlex status` shows what is installed.

#### Install multiple specific engines

Using **uv**:
```bash
uv add StealthPlex --extra curl_cffi --extra seleniumbase
```

Using **pip**:
```bash
pip install "StealthPlex[curl_cffi,seleniumbase]"
```

### 2. Upgrading Engines (Bypass Updates)

Because anti-bot protections change constantly, you should keep all engine packages updated to their latest versions:

Using **uv**:
```bash
uv add --upgrade "StealthPlex[all]"
```

Using **pip** (requires `--upgrade-strategy eager` to force upgrade of all extra engines):
```bash
pip install --upgrade --upgrade-strategy eager "StealthPlex[all]"
```



## Engines

| Engine | Extra | Layer | Upstream | Detailed Docs |
|--------|-------|-------|----------|---------------|
| `wreq` | `wreq` | L1 | [0x676e67/wreq-python](https://github.com/0x676e67/wreq-python) | [wreq Guide](StealthPlex/engines/wreq/README.md) |
| `curl_cffi` | `curl_cffi` | L1 | [lexiforest/curl_cffi](https://github.com/lexiforest/curl_cffi) | [curl_cffi Guide](StealthPlex/engines/curl_cffi/README.md) |
| `cloudscraper` (older) | `cloudscraper` | L2 | [VeNoMouS/cloudscraper](https://github.com/VeNoMouS/cloudscraper) | [cloudscraper Guide](StealthPlex/engines/cloudscraper/README.md) |
| `scrapling` | `scrapling` | L3 | [D4Vinci/Scrapling](https://github.com/D4Vinci/Scrapling) | [scrapling Guide](StealthPlex/engines/scrapling/README.md) |
| `seleniumbase` | `seleniumbase` | L4 | [seleniumbase/SeleniumBase](https://github.com/seleniumbase/SeleniumBase) | [seleniumbase Guide](StealthPlex/engines/seleniumbase/README.md) |
| `camoucat` | own environment | L4 | [daijro/camoucat](https://github.com/daijro/camoucat) | [camoucat Guide](StealthPlex/engines/camoucat/README.md) |

---

## Quick Start

Just call `Fetch()`, no engine needed.

### Basic GET — Parse HTML or JSON

```python
from StealthPlex import Fetch

fetch = Fetch()

resp = fetch.get("https://httpbin.org/get")
print(resp.status_code)
print(resp.text)                           # raw HTML/text
print(resp.json())                         # auto-parse JSON
print(resp.engine)                         # "wreq", "curl_cffi", etc.
print(resp.attempts)                       # ("curl_cffi",) or ("curl_cffi", "seleniumbase", "curl_cffi")
print(resp.ok)                             # True if status < 400
```

### POST with JSON body

```python
from StealthPlex import Fetch

fetch = Fetch()
resp = fetch.post(
    "https://httpbin.org/post",
    json={"username": "admin", "password": "secret"},
    headers={"X-Custom": "value"},
)
print(resp.json())
```

### PUT, DELETE, PATCH, HEAD, OPTIONS

```python
from StealthPlex import Fetch

fetch = Fetch()

# PUT with raw data
resp = fetch.put("https://httpbin.org/put", data="update payload")
print(resp.json())

# DELETE
resp = fetch.delete("https://httpbin.org/delete")
print(resp.status_code)

# PATCH with JSON
resp = fetch.patch("https://httpbin.org/patch", json={"key": "val"})
print(resp.json())

# HEAD (status + headers only)
resp = fetch.head("https://httpbin.org/get")
print(resp.status_code, resp.headers)

# OPTIONS
resp = fetch.options("https://httpbin.org/get")
print(resp.status_code)
```

### Custom Headers, Cookies, Params, Redirects

```python
from StealthPlex import Fetch

fetch = Fetch()

# All parameters work with full IDE autocomplete
resp = fetch.get(
    "https://httpbin.org/get",
    headers={"Authorization": "Bearer token123"},
    cookies={"session": "abc123"},
    params={"q": "stealth scraping", "page": "1"},
    timeout=30.0,
    allow_redirects=False,         # or redirect=False
)
print(resp.status_code)
print(resp.json())
```

### Custom Fallback Order

```python
from StealthPlex import Fetch

# Only use these two engines, in this order
fetch = Fetch(fallback=["curl_cffi", "seleniumbase"])
resp = fetch.get("https://example.com")
print(resp.engine)
```

### On a Server

```python
from StealthPlex import Fetch

fetch = Fetch(proxy="http://user:password@host:port")
resp = fetch.get("https://protected-site.com")
if resp.block and resp.block.kind == "ip_ban":
    print("this site refuses the IP address, use another proxy")
```

Measured in January 2027 on GitHub's servers, without a proxy, on three public Cloudflare test pages:

| Server | Browser | Passed | First visit | Later requests |
|--------|---------|--------|-------------|----------------|
| Linux, also in Docker | Brave | 36 of 36 | 7 to 13 s, once 22 s | 0.1 to 0.2 s |
| Windows | Chrome | 24 of 24 | 8 to 21 s, once 46 s | 0.1 to 0.2 s |
| Linux | Chrome, Edge, Firefox or Camoucat | none | - | - |

So on a Linux server install Brave and `Xvfb`, a screen in memory. StealthPlex finds both by itself:

```bash
curl -fsS https://dl.brave.com/install.sh | sh
sudo apt install xvfb
```

The same in Docker:

```dockerfile
FROM python:3.13-slim
RUN apt-get update && apt-get install -y curl xvfb && curl -fsS https://dl.brave.com/install.sh | sh
RUN pip install "StealthPlex[all]"
```

Other providers may behave differently, so measure yours: `python tests/test_server.py smart` from this repository.

- **Screen:** Brave needs `Xvfb`. Cloudflare refuses it with `headless=True`.
- **Traffic:** a first visit with a Cloudflare check takes 5 to 8 MB, later requests only the page itself.
- **Docker:** start the container with `docker run --init`. Without it, ended browser processes stay in the process list as zombies.
- **IP address:** many sites distrust data-center addresses, and no engine can change that. Use a proxy. The browser and the fast requests both go through it, because a pass only counts for the address that earned it. Use a proxy that keeps one address, not one that changes it on every request.
- **Options:** `Fetch(headless=True)` always hides the browser, `headless=False` always shows it. `browser_timeout=90` is the time all browsers together may take for one request. `timeout=` on a request counts for the fast engines only.

---

## Engine-Specific Examples

For full upstream API access (types, autocomplete, docs), bind to a specific engine:

#### wreq (TLS Impersonation - Async)
```python
import asyncio
from StealthPlex import Fetch

async def main():
    fetch = Fetch(engine="wreq")
    response = await fetch.get("https://example.com", emulation=fetch.Emulation.Firefox149)
    print(await response.text())

asyncio.run(main())
```

#### curl_cffi (TLS Impersonation - Sync/Async)
```python
from StealthPlex import Fetch

fetch = Fetch(engine="curl_cffi")
response = fetch.get("https://example.com", impersonate="chrome124")
print(response.text)
```

#### cloudscraper (older)
```python
from StealthPlex import Fetch

fetch = Fetch(engine="cloudscraper")
scraper = fetch.create_scraper(browser="chrome")
response = scraper.get("https://example.com")
print(response.text)
```

#### scrapling (Stealth Browser Fetch & Selector)
```python
from StealthPlex import Fetch

fetch = Fetch(engine="scrapling")
response = fetch.fetcher.fetch("https://example.com")
print(response.text)
```

#### seleniumbase (Hard-Target Browser UC/CDP Automation)
```python
from StealthPlex import Fetch

fetch = Fetch(engine="seleniumbase")
with fetch.SB(uc=True) as sb:
    sb.activate_cdp_mode("https://example.com")
    sb.sleep(2.0)
    print(sb.get_page_source())
```

---

## API Summary

| Need | Use | Docs |
|------|-----|------|
| **Pick the engine automatically (recommended)** | **`Fetch()`** | — |
| Proxy for all engines | `Fetch(proxy="http://user:password@host:port")` | — |
| Custom engine order | `Fetch(fallback=["wreq", "curl_cffi"])` | — |
| Full [wreq](https://github.com/0x676e67/wreq-python) API | `Fetch(engine="wreq")` | [Guide](StealthPlex/engines/wreq/README.md) |
| Full [curl_cffi](https://github.com/lexiforest/curl_cffi) API | `Fetch(engine="curl_cffi")` | [Guide](StealthPlex/engines/curl_cffi/README.md) |
| Full [cloudscraper](https://github.com/VeNoMouS/cloudscraper) API | `Fetch(engine="cloudscraper")` | [Guide](StealthPlex/engines/cloudscraper/README.md) |
| Adaptive fetch ([Scrapling](https://github.com/D4Vinci/Scrapling)) | `Fetch(engine="scrapling")` | [Guide](StealthPlex/engines/scrapling/README.md) |
| Full [SeleniumBase](https://github.com/seleniumbase/SeleniumBase) API | `Fetch(engine="seleniumbase")` | [Guide](StealthPlex/engines/seleniumbase/README.md) |
| Full [Camoucat](https://github.com/daijro/camoucat) API (own environment) | `Fetch(engine="camoucat")` | [Guide](StealthPlex/engines/camoucat/README.md) |
| Shortcuts | `curl_fetch()`, `wreq_fetch()`, `cloudscraper_fetch()`, `scrapling_fetch()`, `seleniumbase_fetch()`, `camoucat_fetch()` | — |
