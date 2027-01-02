<p align="center">
  <img
    src="https://github.com/SSujitX/StealthPlex/raw/master/stealthplex_logo.png"
    alt="StealthPlex Logo"
    width="150"
  />
</p>

# StealthPlex

**Ask for a page and get it, also when the site is protected by Cloudflare or another bot check.**

```bash
uv add StealthPlex    # or: pip install StealthPlex
```

```python
from StealthPlex import Fetch

fetch = Fetch()
page = fetch.get("https://protected-site.com")
print(page.text)
```

That is all. There is nothing to choose and nothing else to install:

- **Fast first.** Every request goes out with the fingerprint and the headers of a real Chrome, in
  a fraction of a second.
- **A browser only when needed.** When a site wants to check your browser, StealthPlex opens a real
  one, passes the check and closes it. All further requests to that site are fast again, also
  `POST`, and also after a restart of your program.
- **Sets itself up.** If there is no suitable browser, the first protected page downloads one and
  shows the progress. That happens once.
- **Sync and async**, with the same functions.

```text
✓ Found Brave 1.101.68  0.6 s
✓ Downloading Brave 1.101.68 (github.com) (222.1 MB)  2.4 s
✓ Verified Brave 1.101.68 checksum  0.5 s
✓ Brave 1.101.68 ready  2.3 s
✓ protected-site.com: check passed  7.2 s
```

## What it gets through

| Protection | How |
|------------|-----|
| Cloudflare, also Turnstile | Waits like a visitor and clicks the box |
| DataDome | Passes the check of the browser and moves the slider |
| PerimeterX (HUMAN) | Presses and holds the button |
| Kasada, Akamai, Imperva, AWS, F5, Fastly, Vercel, Anubis, Qrator, DDoS-Guard, Sucuri | Lets the check run in a real browser |

All of it happens by itself. Which protection a site has does not matter to your code.

## Get, send, read

```python
page = fetch.get("https://site.com/search", params={"q": "shoes"})
page = fetch.post("https://site.com/login", data={"name": "ann", "password": "secret"})  # a form
page = fetch.post("https://site.com/api/items", json={"name": "shoe"})                   # JSON
page = fetch.get("https://site.com/api/items", headers={"authorization": "Bearer ..."})
```

`put`, `patch`, `delete`, `head` and `options` work the same way. Cookies are kept between requests,
so after a login you stay logged in. Every request also takes `cookies=`, `timeout=`, `proxy=` and
`allow_redirects=`.

| You get | What it is |
|---------|------------|
| `page.text`, `page.content` | The page as text or bytes |
| `page.json()` | The answer of an API |
| `page.status_code`, `page.ok` | `200`, and true below 400 |
| `page.url`, `page.headers`, `page.cookies` | Final address, headers and cookies |
| `page.blocked`, `page.block` | True if the site still refuses, and why |

## Many pages at the same time

```python
import asyncio
from StealthPlex import AsyncFetch

async def main():
    async with AsyncFetch() as fetch:
        urls = [f"https://site.com/page/{n}" for n in range(1, 101)]
        pages = await asyncio.gather(*(fetch.get(url) for url in urls))
        print(len(pages), "pages")

asyncio.run(main())
```

If the site has a check, one browser passes it for all 100 requests. Use one `fetch` for all your
requests, so that connections, cookies and passed checks are shared.

## Settings

All of them are optional, for `Fetch()` and `AsyncFetch()`:

| Setting | Meaning |
|---------|---------|
| `proxy="http://user:password@host:port"` | Send everything through this proxy |
| `headless=True` | Never show a browser window. Many checks refuse a hidden browser, so leave it out if you can |
| `browser_timeout=90` | Seconds the browser may take for one page |
| `remember=False` | Do not save passed checks on disk |
| `progress=True` or `False` | Always or never show messages. Normally a terminal shows all, a log only the setup |

## When a site still refuses

`page.block` says what would help:

| `page.block.kind` | What to do |
|-------------------|------------|
| `ip_ban` | The site has banned your IP address. Use another one with `proxy=` |
| `rate_limit` | Too many requests. Wait `page.block.retry_after` seconds |
| `challenge`, `captcha`, `denied` | Not even the browser got through. Another IP address often helps |

Strict sites also judge your IP address. If many robots used it before, as with some cheap
servers, they refuse every browser from there, and only `proxy=` with a better address helps.

If no page came back at all, for example without internet, you get a `StealthPlexError`.

## Servers and Docker

Works on Windows, macOS and Linux. Cloudflare refuses Chrome on Linux servers, so StealthPlex opens
Brave there, in a window on a screen that exists only in memory. As `root`, as in most containers,
it installs everything by itself. Without these rights it prints the one command an administrator
has to run.

In an image, do the setup while building, so that no request has to wait for it:

```dockerfile
FROM python:3.13-slim
COPY --from=ghcr.io/astral-sh/uv:latest /uv /bin/
RUN uv pip install --system StealthPlex && python -m StealthPlex install
```

Alpine Linux cannot run the browser. Use a Debian or Ubuntu image.

| Where it was tested | Protected pages that arrived |
|---------------------|------------------------------|
| Linux servers of GitHub | 36 of 36 |
| Windows servers of GitHub | 24 of 24 |

## Good to know

- No tool gets through everywhere. Captchas where you choose pictures or solve a puzzle, such as
  those of Google or AWS, need a paid solving service, which is not built in.
- A browser on a server, or behind a proxy, shows the time zone of its address. To learn it,
  StealthPlex asks Cloudflare once in ten minutes, and only before it opens a browser.
- The browser and the saved passes are in the folder `.stealthplex` in your home folder. Delete it
  and everything is gone. `STEALTHPLEX_HOME` changes the place, `STEALTHPLEX_NO_DOWNLOAD=1` forbids
  downloads.
- Protections change all the time. The tools inside are tested against real Cloudflare pages every
  day, and a new version comes out when one of them has an update:

```bash
uv lock --upgrade-package StealthPlex && uv sync    # or: pip install --upgrade StealthPlex
```

## Inside

StealthPlex stands on great open-source work:
[curl_cffi](https://github.com/lexiforest/curl_cffi),
[wreq](https://github.com/0x676e67/wreq-python),
[SeleniumBase](https://github.com/seleniumbase/SeleniumBase),
[Scrapling](https://github.com/D4Vinci/Scrapling),
[Camoucat](https://github.com/daijro/camoucat) and the
[Brave](https://brave.com) browser. If you know these tools and want to use one of them directly or
change the order, see
[Advanced use](https://github.com/SSujitX/StealthPlex/blob/master/docs/advanced.md).
