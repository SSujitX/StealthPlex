"""Fetch() on the sites that refused servers, each twice; three at a time."""
import os
src = open("lab/smart.py", encoding="utf-8").read()
a = src.index('SITES = """'); b = src.index('""".split()')
sites = """https://www.etsy.com/
https://www.pokemoncenter.com/
https://www.g2.com/
https://www.tripadvisor.com/
https://www.reuters.com/
https://www.ebay.com/sch/i.html?_nkw=lamp
https://www.glassdoor.com/Job/index.htm
https://www.realtor.com/
https://stockx.com/sneakers
https://www.chewy.com/
https://www.hyatt.com/
https://www.ticketmaster.com/"""
from StealthPlex import clock
print("zone", clock._zone_of_address(None), clock.browser_zone(), flush=True)
exec(src[:a] + 'SITES = """' + sites + src[b:])
