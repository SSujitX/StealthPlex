"""Fetch() on protected sites, each twice with one client; three at a time."""
import os, re, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
os.environ["STEALTHPLEX_HOME"] = tempfile.mkdtemp(prefix="sp-home-")
from StealthPlex import Fetch

SITES = """https://www.fiverr.com/
https://www.pokemoncenter.com/
https://www.hyatt.com/
https://www.realtor.com/
https://www.g2.com/
https://www.tripadvisor.com/
https://www.etsy.com/
https://www.adidas.com/us
https://www.booking.com/
https://www.indeed.com/jobs?q=python
https://www.reuters.com/
https://www.idealista.com/
https://www.glassdoor.com/Job/index.htm
https://www.zillow.com/homes/for_sale/
https://www.walmart.com/search?q=lamp
https://stockx.com/sneakers
https://www.homedepot.com/
https://www.ticketmaster.com/
https://www.google.com/search?q=wooden+train""".split()


def look(url):
    fetch, lines = Fetch(browser_timeout=45, progress=False), []
    for _ in (1, 2):
        began = time.monotonic()
        try:
            r = fetch.get(url, timeout=15)
            title = (re.search(r"<title[^>]*>(.*?)</title>", r.text, re.S | re.I) or [0, ""])[1]
            lines.append(
                f"{time.monotonic() - began:5.1f}s {url[8:45]:37} {r.status_code} {str(r.block):24} "
                f"{len(r.text):8} {title.strip()[:40]!r} {'>'.join(r.attempts)}"
            )
            if r.block:
                break
        except Exception as exc:
            lines.append(f"{url} {type(exc).__name__}: {str(exc)[:200]}")
            break
    print("\n".join(lines), flush=True)


Fetch(progress=False, fallback=["seleniumbase"]).get("https://example.com/")
with ThreadPoolExecutor(3) as pool:
    list(pool.map(look, SITES))
