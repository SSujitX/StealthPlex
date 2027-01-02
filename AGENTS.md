# StealthPlex — agent rules

## Naming (banned words)

| Banned | Use instead |
|--------|-------------|
| `backend`, `Backend`, `backends/` | **engine** concept; implementations in `StealthPlex/engines/` |
| `policy`, `Policy` | `engine=` or `fallback=` |
| `open_backend`, `open_engine`, `Use` | **`Fetch`** |
| `Client` as factory | **`Fetch(engine=...)`** — `Client` only as upstream wreq type |
| `Engine` as factory callable | **`Fetch(engine=...)`** — `Engine` Protocol in `engines/base.py` only |

`AsyncFetch` is the async twin of `Fetch()`, with the same settings and the same `Response`.

## Goal

Users ask for a page and get it. They never choose an engine, a stealth option or a browser:
`Fetch()` and `AsyncFetch()` do all of that. `engine=` and `fallback=` are for experts and stay
out of the README; they are described in `docs/advanced.md`.

## Tooling

- **uv only** (`uv sync`, `uv add`, `uv run`, `uv lock`)
- Python `>=3.11`; manual check `uv run tests/test_*.py` (no pytest/ruff)
- Every install has curl_cffi, wreq, seleniumbase and scrapling; `cloudscraper` is an extra
- `camoucat` needs another Playwright version than scrapling, so it runs in its own
  environment: `python -m StealthPlex install camoucat`

## Libraries

| Engine | PyPI | Installed | Layer | GitHub |
|--------|------|-----------|-------|--------|
| wreq | `wreq` | always | L1 | https://github.com/0x676e67/wreq-python |
| curl_cffi | `curl-cffi` | always | L1 | https://github.com/lexiforest/curl_cffi |
| cloudscraper | `cloudscraper` | extra `cloudscraper` | L2 | https://github.com/VeNoMouS/cloudscraper |
| scrapling | `scrapling` | always | L3 | https://github.com/D4Vinci/Scrapling |
| seleniumbase | `seleniumbase` | always | L4 | https://github.com/seleniumbase/SeleniumBase |
| camoucat | `camoucat` | own environment | L4 | https://github.com/daijro/camoucat |

- `pyproject.toml` names the oldest engine versions that passed all tests; a daily workflow
  tests newer ones on real Cloudflare pages, raises them and releases a patch version
- `DEFAULT_FALLBACK`: curl_cffi→wreq→seleniumbase→scrapling→camoucat (installed only);
  on Linux without a screen seleniumbase comes first if there is a Brave and headless is not
  True, otherwise camoucat
- seleniumbase starts Brave in a window on Linux, and anywhere if Chrome is missing: Cloudflare
  refuses Chrome, Edge, camoucat and a headless Brave on Linux servers
- scrapling never passed Cloudflare with Brave (it waits until the time limit), so the automatic
  order has it only on computers with a screen and Chrome
- Without a screen Brave draws its window into memory (`--ozone-platform=headless`, not
  `--headless`), so no Xvfb is needed; Chrome and camoucat still use Xvfb
- Never click a Cloudflare check earlier than SeleniumBase does: clicks in the first second
  failed 0 of 8, and its fast mode made Windows worse
- Every browser gets `--disable-component-update`: without it Brave downloads 30 to 90 MB per start
- cloudscraper is opt-in only: no PyPI release since 2023
- Cookies of a refused request never go to the browser: with them PerimeterX and Kasada refused
  every visit, without them they let it in
- A server browser must not show UTC (`clock.py`): Kasada let it in 0 of 2 times, and 3 of 3 times
  with the zone of its address
- Pages must see a mouse (`--blink-settings`), a window in front, whole mouse points and a force of
  0.5 while the button is down. Before that DataDome let servers into G2 from 1 of 4 addresses,
  also after its slider was solved; since then from 2 of 2
- Quick requests name the newest Chrome (`chrome.py`, raised daily) and send its headers in its
  order, measured from a real one: cookies come before `priority`
- Without SwiftShader Cloudflare takes twice as long; claiming Chrome OS made everything worse
- Etsy and Pokemon Center judge the address: the same browser passes from one and not from another

## User API (two paths only)

```python
from StealthPlex import AsyncFetch, Fetch

# Bound engine: full upstream API on the fetch handle
fetch = Fetch(engine="curl_cffi")
fetch.get(url, impersonate="chrome")       # curl_cffi.get
s = fetch.Session()                        # curl_cffi.Session()
ws = fetch.WebSocket(...)                  # curl_cffi.WebSocket

fetch = Fetch(engine="wreq")
await fetch.get(url, emulation=fetch.Emulation.Firefox149)

fetch = Fetch(engine="cloudscraper")
scraper = fetch.create_scraper(browser="chrome")
scraper.get(url)

# Smart client: fast HTTP first, browser only when the site asks for one
fetch = Fetch()                        # also proxy=, headless=, browser_timeout=, remember=, progress=
resp = fetch.get(url)                  # StealthPlex.response.Response
page = await AsyncFetch().get(url)     # the async twin, same settings and Response
```

| Need | Use |
|------|-----|
| curl_cffi 1:1 + IDE hints | `Fetch(engine="curl_cffi")` — full package via `__getattr__` |
| wreq 1:1 + IDE hints | `Fetch(engine="wreq")` |
| cloudscraper 1:1 + IDE hints | `Fetch(engine="cloudscraper")` |
| seleniumbase 1:1 + IDE hints | `Fetch(engine="seleniumbase")` |
| Right engine picked by the kind of block | `Fetch()` → StealthPlex `Response` |
| Custom fallback order | `Fetch(fallback=["wreq", "curl_cffi"])` |

## Engine handles

| Engine | Handle | Call |
|--------|--------|------|
| wreq | module proxy | `await fetch.get(...)`, `fetch.Client(...)`, `fetch.blocking.Client` |
| curl_cffi | module proxy | `fetch.get`, `fetch.aio.get`, `fetch.Session`, `fetch.AsyncSession` |
| cloudscraper | module proxy | `fetch.create_scraper().get(...)`, `fetch.get_tokens(url)` |
| scrapling | `.fetcher` | `fetch.fetcher.fetch(..., headless=)` |
| seleniumbase | module proxy | `with fetch.SB(uc=True) as sb: sb.activate_cdp_mode(url)`, `sb.cdp.*`, `fetch.sb_cdp` |

- IDE: per-engine `proxy.pyi`; runtime `apply_fetch_doc()` for hover on assigned `fetch`
- `Fetch(engine=...)` and `Fetch(fallback=...)` mutually exclusive
- `Fetch()`: `DEFAULT_FALLBACK`, skip uninstalled
- `fallback=[...]`: custom engine order only
- Never change Python packages at run time
- The first request that needs a browser may set one up (`provision.py`): only once, with a
  message, checked by SHA-256, never through the proxy of the user, off with
  `STEALTHPLEX_NO_DOWNLOAD=1`

## Layout (no `src/` — package at repo root)

```
StealthPlex/                         # repo root
  StealthPlex/                       # import StealthPlex (capital S and P)
    factory.py / factory.pyi      # Fetch()
    fallback_client.py          # FallbackClient and AsyncFallbackClient: only the verbs
    router.py                   # Router: picks the engine, reuses passes; for both clients
    chrome.py                   # name, version and header order of today's Chrome
    clock.py                    # time zone of the address, for the browser
    steps.py                    # the steps of a request, run by threads or by asyncio
    options.py / headers.py     # options of a request, headers of a real browser
    detect.py / blocks.py       # which kind of block a response is
    session.py / cookies.py     # cookies per site, earned passes
    passbook.py / home.py       # passes kept in ~/.stealthplex/passes.json
    provision.py / progress.py  # sets up Brave by itself, messages on stderr
    identity.py                 # Cookie, Identity (browser that earned a pass)
    browsers.py                 # Chrome and Brave lookup, windows on servers
    processes.py                # worker processes: time limit, no process or file left behind
    install.py / __main__.py    # python -m StealthPlex install|status
    engines/
      curl_cffi/                  # proxy.py, proxy.pyi, engine.py, _docs.py
      wreq/
      cloudscraper/
      scrapling/                # worker.py runs in its own process
      seleniumbase/             # worker.py runs in its own process
      camoucat/                 # worker.py runs in camoucat's own environment
  tests/
    test_curl_cffi.py           # one file per engine, live
    test_core.py                # offline, also test_detect.py and test_client.py
    test_browsers.py            # fake browsers: time limits, nothing left running
    test_provision.py           # offline: setup of Brave from a local server, messages
    test_server.py              # live, public Cloudflare test pages
    test_updates.py             # offline: the script that looks for newer engines
  .github/workflows/
    tests.yml                   # all tests on one Linux and one Windows machine
    engines.yml                 # daily: newer engines, tested and released as a patch
    pypi-publish.yml            # release
  .github/scripts/              # what the workflows run; run-tests.sh runs every test file
```

- `import StealthPlex` not `stealthplex` (Windows: never delete `stealthplex` folder — same path as `StealthPlex`)
- Built with `uv_build`: `module-name = "StealthPlex"`, `module-root = ""`; stubs `*.pyi` included

## Implementation

- `Fetch()` in `factory.py` with `@overload` per `EngineId`
- `Engine` Protocol in `engines/base.py`; `*Engine` in `engines/*/engine.py`
- `Response`: `status_code`, `headers`, `content`, `text`, `url`, `cookies`, `engine`, `attempts`, `handle`, `block`
- Cookies always keep their domain; never send a cookie of one site to another
- A pass works only with the same identity (user agent, client hints) and the same proxy
- Never send a POST or PATCH again when it may have reached the site
- `browser_timeout` is shared by all browsers of one request; every browser has a hard limit
- Browsers run only through `run_worker`: own process, own temporary folder
- Proxy user and password never appear in logs, errors or process arguments
- Upstream kwargs via handle only

## Git commits

- Use conventional prefixes: `feat:`, `fix:`, `docs:`, `test:`, `chore:`, etc.
- **Never** add `Co-authored-by: Cursor <cursoragent@cursor.com>` (or any Cursor co-author trailer) to commit messages.
- Do not add other agent/tool co-author lines unless the user explicitly requests them.

## Release

- GitHub → Actions → Release → Run workflow → bump `patch`, `minor`, `major` or `current`
- `dry_run` tests, builds and logs in to PyPI, but signs, pushes and publishes nothing
- The workflow raises the version in `pyproject.toml` and `uv.lock`, commits and tags `vX.Y.Z`
- PyPI trusts the workflow file, no token: never rename `.github/workflows/pypi-publish.yml`
- Release notes come from the commit messages, so every subject must make sense to users
- Stopped after the tag was pushed: run it again from that tag ("Use workflow from") with `current`

## GitHub Actions

- All projects of the owner share the machines: never more than one Linux and one Windows job for
  tests; put new checks into `run-tests.sh`, not into new jobs
- `engines.yml` looks for newer engines every day in one short job and tests only when there are
  some, on Mondays, by hand and on pushes to `feat/**`
- A failed daily run opens the issue "Engine tests failed", the next good one closes it
- camoucat is tested offline only: Cloudflare refuses it on servers and it needs 6.5 GB

## Code style

- One-line docstrings; full `ANN`; max line 100

## Commands

```bash
uv run tests/test_curl_cffi.py
uv run tests/test_wreq.py
uv sync --extra cloudscraper && uv run tests/test_cloudscraper.py
uv run tests/test_scrapling.py
uv run tests/test_seleniumbase.py
uv run tests/test_core.py
uv run tests/test_detect.py && uv run tests/test_client.py
uv run tests/test_browsers.py && uv run tests/test_camoucat.py
uv run tests/test_provision.py && uv run tests/test_updates.py
uv run tests/test_server.py            # live, public Cloudflare test pages
uv lock --upgrade
```
