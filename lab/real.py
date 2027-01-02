"""Fetch() on the sites that refused servers, each twice; three at a time."""
import os
src = open("lab/smart.py", encoding="utf-8").read()
a = src.index('SITES = """'); b = src.index('""".split()')
sites = """https://pypi.org/search/?q=curl
https://git.kernel.org/
https://bugs.winehq.org/
https://code.videolan.org/
https://www.g2.com/
https://www.tripadvisor.com/
https://www.reuters.com/
https://www.yelp.com/
https://www.realtor.com/
https://www.hyatt.com/
https://www.wayfair.com/
https://www.fiverr.com/
https://www.ebay.com/sch/i.html?_nkw=lamp
https://www.digikey.com/
https://www.upwork.com/
https://www.indeed.com/jobs?q=python
https://www.glassdoor.com/Job/index.htm
https://www.booking.com/
https://www.walmart.com/
https://www.homedepot.com/
https://www.google.com/search?q=python
https://www.idealista.com/
https://www.ozon.ru/
https://www.etsy.com/"""
from StealthPlex import clock
print("zone", clock._zone_of_address(None), clock.browser_zone(), flush=True)
exec(src[:a] + 'SITES = """' + sites + src[b:])
