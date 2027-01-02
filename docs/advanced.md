# Advanced use

You do not need this page for normal work: `Fetch()` and `AsyncFetch()` pick the engine, its
settings and the browser by themselves. Use it when you want the full API of one of the tools
behind StealthPlex, or your own order.

## Your own order

```python
from StealthPlex import Fetch

fetch = Fetch(fallback=["wreq", "seleniumbase"])  # only these two, in this order
```

Normal order: `curl_cffi`, `wreq`, `seleniumbase`, `scrapling`, `camoucat`. The first two send
fast requests, the others are browsers and only start when a site asks for one. `scrapling` is
left out on Linux servers and where Chrome is missing, because it never passed there.

## The engines

| Engine | What it is | Guide |
|--------|------------|-------|
| `curl_cffi` | Fast requests that look like Chrome, [lexiforest/curl_cffi](https://github.com/lexiforest/curl_cffi) | [Guide](../StealthPlex/engines/curl_cffi/README.md) |
| `wreq` | The same idea in Rust, [0x676e67/wreq-python](https://github.com/0x676e67/wreq-python) | [Guide](../StealthPlex/engines/wreq/README.md) |
| `seleniumbase` | Real Chrome or Brave, [seleniumbase/SeleniumBase](https://github.com/seleniumbase/SeleniumBase) | [Guide](../StealthPlex/engines/seleniumbase/README.md) |
| `scrapling` | Real Chrome through Patchright, [D4Vinci/Scrapling](https://github.com/D4Vinci/Scrapling) | [Guide](../StealthPlex/engines/scrapling/README.md) |
| `camoucat` | Changed Firefox, [daijro/camoucat](https://github.com/daijro/camoucat) | [Guide](../StealthPlex/engines/camoucat/README.md) |
| `cloudscraper` | For older Cloudflare checks, [VeNoMouS/cloudscraper](https://github.com/VeNoMouS/cloudscraper) | [Guide](../StealthPlex/engines/cloudscraper/README.md) |

The first four come with every install. The other two need one command:

```bash
python -m StealthPlex install camoucat   # own environment, needs 6.5 GB of free space
uv add "StealthPlex[cloudscraper]"        # or: pip install "StealthPlex[cloudscraper]"
```

## The full API of one engine

`Fetch(engine="...")` gives you the original tool, with its own options and answers. Nothing is
chosen for you then. The functions `curl_fetch()`, `wreq_fetch()`, `cloudscraper_fetch()`,
`scrapling_fetch()`, `seleniumbase_fetch()` and `camoucat_fetch()` are shortcuts for it.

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

## What a request looks like

Without your own `impersonate=` or `emulation=`, a quick request is the newest Chrome in every
detail a site can see: the encryption, the order of the headers and of the cookies, and the version.
The version is raised by a daily workflow. Your own headers always win.

With `engine=` or your own `impersonate=`, `emulation=`, `extra_fp=` or `orig_headers=`, nothing of
this is touched.

## What the browser does

- It closes as soon as the page is there, or when the site refuses for good. An unknown refusal
  gets three seconds to turn into the page.
- At most three browsers are open at once, fewer on small machines. Waiting for a free one does not count against
  `browser_timeout`.
- Its mouse is its own. The mouse of your computer never moves.
- On a computer that is set to UTC, and behind a proxy, it shows the time zone of its address. That
  takes one question to `workers.cloudflare.com` through the same proxy. On Windows the browser
  always shows the time of the computer.

## Environment variables

| Name | Effect |
|------|--------|
| `STEALTHPLEX_HOME` | Folder for the browser and the saved passes, normally `.stealthplex` in your home folder |
| `STEALTHPLEX_NO_DOWNLOAD=1` | Never download a browser or install system packages |
| `STEALTHPLEX_QUIET=1` | No messages |
