# Camoucat Engine Detail

The **camoucat** engine integrates [daijro/camoucat](https://github.com/daijro/camoucat)
(formerly Camoufox), a Firefox-based Playwright browser launcher built for headless and
server environments.

Because `camoucat>=0.5.13` requires `playwright<1.63` and `browserforge==2.0.1` while
Scrapling requires `playwright>=1.64.1`, StealthPlex runs Camoucat in an isolated
subprocess environment during `Fetch()` fallback requests.

- **Upstream Project**: [daijro/camoucat](https://github.com/daijro/camoucat)
- **PyPI Package**: `camoucat>=0.5.13` (versions below `0.5` are placeholder builds and ignored)
- **Engine Kind**: `browser`

---

## 1. Setup

### Isolated Managed Environment (Recommended for `Fetch()` Fallback)

Install Camoucat into `~/.stealthplex/envs/camoucat` (override with `STEALTHPLEX_HOME`)
and download its browser binary explicitly:

```bash
python -m StealthPlex install camoucat
```

StealthPlex never downloads browsers automatically during a request. The browser archive
is ~1.63 GB compressed and ~3.5 GB unpacked (~6.25 GB free disk space required including
a 1 GB safety margin) and is cached in `~/.cache/camoucat` on Linux. When the download stops
with "rate limit exceeded", many people share your IP address: set `GITHUB_TOKEN` and repeat.

### Bound Engine Mode (`Fetch(engine="camoucat")`)

To use the full upstream Camoucat Python API directly, install `camoucat>=0.5.13` and its
browser in your active environment:

```bash
pip install -U "camoucat>=0.5.13"
python -m camoucat fetch
```

---

## 2. API Reference & Usage

### Sync Context Manager

```python
from StealthPlex import Fetch

fetch = Fetch(engine="camoucat")

with fetch.Camoucat(headless=True) as browser:
    page = browser.new_page()
    page.goto("https://example.com")
    print(page.title())
```

### Async Context Manager

```python
import asyncio
from StealthPlex import Fetch

async def main() -> None:
    fetch = Fetch(engine="camoucat")
    async with fetch.AsyncCamoucat(headless=True) as browser:
        page = await browser.new_page()
        await page.goto("https://example.com")
        print(await page.title())

asyncio.run(main())
```

### Proxy Configuration

```python
from StealthPlex import Fetch

fetch = Fetch(engine="camoucat")

with fetch.Camoucat(
    headless=True,
    proxy={"server": "http://proxy.example.com:8080", "username": "u", "password": "p"},
) as browser:
    page = browser.new_page()
    page.goto("https://example.com")
```

---

## 3. Fallback Client Integration

In `Fetch()` / `Fetch(fallback=["camoucat"])`, `CamoucatEngine` launches
`StealthPlex/engines/camoucat/worker.py` in a separate process using the active Python
environment if real `camoucat>=0.5` is installed there, or the managed environment
otherwise. Request jobs (including proxy credentials and cookies) are passed over `stdin`
so secrets never appear in command-line arguments, logs, or error messages.
