"""Run: uv run tests/test_detect.py."""

from __future__ import annotations

import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime

from StealthPlex.blocks import Block, BlockKind
from StealthPlex.detect import detect_block
from StealthPlex.response import Response


def _response(
    *,
    status: int = 200,
    body: str = "",
    headers: dict[str, str] | None = None,
    content_type: str | None = None,
    cookies: dict[str, str] | None = None,
) -> Response:
    """Build a Response for detection tests."""
    final_headers = dict(headers or {})
    if content_type is not None:
        final_headers.setdefault("content-type", content_type)
    return Response(
        status_code=status,
        headers=final_headers,
        content=body.encode("utf-8"),
        text=body,
        url="https://example.test/page",
        cookies=dict(cookies or {}),
        engine="curl_cffi",
        handle=None,
    )


def _cloudflare(*, status: int, body: str, content_type: str) -> Response:
    """Build a Response that Cloudflare itself has sent."""
    headers = {"server": "cloudflare", "cf-ray": "abc-DAC"}
    return _response(status=status, body=body, headers=headers, content_type=content_type)


def _expect(
    response: Response,
    vendor: str,
    kind: BlockKind,
    code: str | None = None,
) -> Block:
    """Assert a block with the given vendor, kind and code."""
    block = detect_block(response)
    assert block is not None, f"expected {vendor} {kind}"
    assert block.vendor == vendor, block
    assert block.kind == kind, block
    assert block.code == code, block
    return block


def test_cloudflare_header_challenge() -> None:
    """The official cf-mitigated header is a challenge, case-insensitively."""
    _expect(
        _response(status=403, headers={"CF-Mitigated": "Challenge"}),
        "cloudflare",
        "challenge",
    )
    assert detect_block(_response(body="<h1>Hello</h1>", content_type="text/html")) is None


def test_cloudflare_body_challenge() -> None:
    """_cf_chl_opt is a challenge; cType interactive upgrades it to captcha."""
    challenge = "<script>window._cf_chl_opt={cType: 'managed'};</script>"
    interactive = "<script>window._cf_chl_opt={cType: 'interactive'};</script>"
    for status in (403, 503):
        for body, kind in ((challenge, "challenge"), (interactive, "captcha")):
            _expect(
                _response(status=status, body=body, content_type="text/html"),
                "cloudflare",
                kind,
            )
    assert detect_block(_response(body="<p>No challenge here.</p>")) is None


def test_cloudflare_browser_empty_headers() -> None:
    """A browser may return status 200 and empty headers for a challenge page."""
    script = (
        "<script>window._cf_chl_opt={cType:'%s'};"
        "a.src='/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1'</script>"
    )
    html = {"content-type": "text/html"}
    for name, kind in (("managed", "challenge"), ("interactive", "captcha")):
        _expect(_response(status=200, headers={}, body=script % name), "cloudflare", kind)
        # Scrapling and camoucat also give the headers.
        seen = replace(_response(status=200, headers=html, body=script % name), engine="camoucat")
        _expect(seen, "cloudflare", kind)


def test_cloudflare_jsd_script_is_not_block() -> None:
    """The jsd challenge-platform script is added to ordinary pages."""
    body = (
        '<html><head><script src="/cdn-cgi/challenge-platform/scripts/jsd/main.js">'
        "</script></head><body><h1>Normal page</h1></body></html>"
    )
    assert detect_block(_response(body=body, content_type="text/html")) is None


def test_cloudflare_turnstile_is_not_block() -> None:
    """A Turnstile widget on a login page is not a block page."""
    body = (
        '<html><head><script src="https://challenges.cloudflare.com/turnstile/v0/api.js">'
        '</script></head><body><form>'
        '<div class="cf-turnstile" data-sitekey="abc"></div>'
        "<button>Log in</button></form></body></html>"
    )
    assert detect_block(_response(body=body, content_type="text/html")) is None


def test_cloudflare_ip_ban_codes() -> None:
    """1005-1009 and 1106 are IP bans with the code set."""
    for code in ("1005", "1006", "1007", "1008", "1009", "1106"):
        body = (
            "<title>Access denied | shop.test used Cloudflare to restrict access</title>"
            f'<h1>Error</h1><span class="cf-error-code">{code}</span>'
        )
        _expect(
            _cloudflare(status=403, body=body, content_type="text/html"),
            "cloudflare",
            "ip_ban",
            code,
        )
    assert detect_block(_response(body="<p>Price: 1006 dollars</p>")) is None


def test_cloudflare_rate_limit_and_denied_codes() -> None:
    """1015 is a rate limit; 1010 and 1020 are denials."""
    _expect(
        _cloudflare(status=429, body="<p>Error code: 1015</p>", content_type="text/html"),
        "cloudflare",
        "rate_limit",
        "1015",
    )
    _expect(
        _cloudflare(status=403, body="<p>Error code: 1010</p>", content_type="text/html"),
        "cloudflare",
        "denied",
        "1010",
    )
    _expect(
        _cloudflare(status=403, body="<p>Error code: 1020</p>", content_type="text/html"),
        "cloudflare",
        "denied",
        "1020",
    )
    _expect(
        _cloudflare(
            status=403,
            body="<h1>Sorry, you have been blocked</h1>",
            content_type="text/html",
        ),
        "cloudflare",
        "denied",
    )


def test_cloudflare_plain_text_and_json_error_bodies() -> None:
    """Short text and JSON error bodies can carry Cloudflare codes."""
    _expect(
        _cloudflare(status=403, body="error code: 1020", content_type="text/plain"),
        "cloudflare",
        "denied",
        "1020",
    )
    own_code = '{"success":false,"error_code":1020}'
    assert detect_block(
        _response(status=403, body=own_code, content_type="application/json")
    ) is None, "the site's own number, nothing says Cloudflare"
    _expect(
        _cloudflare(
            status=403,
            body="error code: 1015",
            content_type="text/plain",
        ),
        "cloudflare",
        "rate_limit",
        "1015",
    )
    _expect(
        _cloudflare(
            status=403,
            body='{"cloudflare_error":true,"error_code":1020}',
            content_type="application/json",
        ),
        "cloudflare",
        "denied",
        "1020",
    )
    _expect(
        _cloudflare(
            status=429,
            body='{"cloudflare_error":true,"error_code":1015}',
            content_type="application/json",
        ),
        "cloudflare",
        "rate_limit",
        "1015",
    )
    assert detect_block(
        _cloudflare(
            status=403,
            body='{"error_code":9999}',
            content_type="application/json",
        )
    ) is None


def test_cloudflare_codes_do_not_match_prose_or_prices() -> None:
    """A 200 page talking about errors or showing a price is not a block."""
    docs = (
        "<html><head><title>Cloudflare error codes explained</title></head><body>"
        "<h1>Cloudflare errors</h1>"
        "<p>Error 1020 means access denied. Error code: 1015 is a rate limit.</p>"
        "<p>Just a moment... verify you are human. Cloudflare challenges stop bots.</p>"
        "</body></html>"
    )
    assert detect_block(_response(body=docs, content_type="text/html")) is None
    price = "<html><body><p>Total price: 1020 USD</p></body></html>"
    assert detect_block(_response(body=price, content_type="text/html")) is None


def test_cloudflare_origin_down_codes() -> None:
    """520-526 and bare 530 pages mean the site is down, not a block."""
    for code in range(520, 527):
        body = f"<title>Example | {code}: Site down</title><h1>Error {code}</h1>"
        assert detect_block(
            _response(status=code, body=body, content_type="text/html")
        ) is None
    bare_530 = "<title>Error 1016: Origin DNS error</title>"
    assert detect_block(
        _response(status=530, body=bare_530, content_type="text/html")
    ) is None
    _expect(
        _cloudflare(status=530, body="<p>Error code: 1020</p>", content_type="text/html"),
        "cloudflare",
        "denied",
        "1020",
    )


def test_datadome() -> None:
    """DataDome needs the captcha delivery host and its dd script."""
    body = (
        '<script>var dd={"host":"geo.captcha-delivery.com"};</script>'
        '<iframe src="https://geo.captcha-delivery.com/captcha/"></iframe>'
    )
    _expect(_response(status=403, body=body, content_type="text/html"), "datadome", "captcha")
    only_host = '<iframe src="https://geo.captcha-delivery.com/captcha/"></iframe>'
    assert detect_block(_response(body=only_host, content_type="text/html")) is None
    assert detect_block(
        _response(body="<h1>Welcome</h1>", cookies={"datadome": "abc"})
    ) is None


def test_checks_that_solve_themselves() -> None:
    """Checks of smaller companies are no content, also when they come with status 200."""
    html = {"content-type": "text/html"}
    title = "<title>Making sure you&#39;re not a bot!</title>"
    pages = {
        "anubis": f'{title}<script id="anubis_challenge" type="application/json">{{}}</script>',
        "fastly": (
            '<link href="/_fs-ch-1T1w/assets/styles.css" rel="stylesheet" />'
            "<title>Client Challenge</title><p>Please enable JavaScript to proceed.</p>"
        ),
        "vercel": "<title>Vercel Security Checkpoint</title><p>We're verifying your browser</p>",
        "ddos_guard": "<script src='/.well-known/ddos-guard/js-challenge/index.js'></script>",
        "ozon": "<title>Antibot Challenge Page</title><h2>Please, enable JavaScript</h2>",
        "qrator": '<script src="/__qrator/qauth_utm_v2d_v9118.js" charset="utf-8"></script>',
        "wildberries": '<script src="/__wbaas/challenges/antibot/__static/v2/a.js"></script>',
        "sucuri": "<title>You are being redirected...</title><script>sucuri_cloudproxy_js='';",
        "f5": (
            '<script src="/TSPD/08a?type=9"></script><noscript>Please enable JavaScript to view '
            "the page content.<br/>Your support ID is: 1.</noscript>"
        ),
    }
    for vendor, body in pages.items():
        for status in (200, 403, 429):
            _expect(_response(status=status, headers=html, body=body), vendor, "challenge")
        article = f"<h1>About {vendor}</h1><pre>{body.replace('<', '&lt;')}</pre>"
        assert detect_block(_response(headers=html, body=article)) is None, vendor
        # A normal page may load a part of the protection, but it is long.
        shop = f"{body}<p>{'Shoes. ' * 3000}</p>"
        assert detect_block(_response(headers=html, body=shop)) is None, vendor
    old = f'{title}<script src="/.within.website/x/cmd/anubis/static/js/main.mjs?a=1"></script>'
    _expect(_response(headers=html, body=old), "anubis", "challenge")


def test_checks_sent_to_scripts() -> None:
    """A call to an API gets the check as a small JSON; an error of the API itself is no check."""
    kind = "application/json"
    frame = '{"url":"https://geo.captcha-delivery.com/captcha/?initialCid=A&t=fe"}'
    _expect(_response(status=403, body=frame, content_type=kind), "datadome", "captcha")
    crypto = '{"sec-cp-challenge": "true","provider":"crypto","branding_url_content":"/_sec/cp"}'
    _expect(_response(status=428, body=crypto, content_type=kind), "akamai", "challenge")
    _expect(
        _response(status=429, body='{"cpr_chlge":"true"}', content_type=kind), "akamai", "challenge"
    )
    press = '{"appId":"PXu6b0qd2S","vid":"","blockScript":"/u6b0qd2S/captcha/captcha.js?a=c"}'
    _expect(_response(status=403, body=press, content_type=kind), "perimeterx", "captcha")
    for own in ('{"error":"forbidden"}', '{"url":"https://shop.test/login"}', '{"appId":"A"}'):
        assert detect_block(_response(status=403, body=own, content_type=kind)) is None, own
    assert detect_block(_response(body=frame, content_type=kind)) is None


def test_akamai() -> None:
    """Akamai denies with Access Denied plus Reference # or edgesuite."""
    ref_body = (
        "<html><head><title>Access Denied</title></head><body>"
        "<h1>Access Denied</h1><p>Reference #18.1234abcd.567890</p></body></html>"
    )
    _expect(_response(status=403, body=ref_body, content_type="text/html"), "akamai", "denied")
    edge_body = (
        "<html><body><h1>Access Denied</h1>"
        "<script src='https://errors.edgesuite.net/18.abc'></script></body></html>"
    )
    _expect(_response(status=403, body=edge_body, content_type="text/html"), "akamai", "denied")
    assert detect_block(_response(body="<h1>Access Denied</h1>")) is None


def test_imperva() -> None:
    """Imperva challenges via _Incapsula_Resource and denies via incident ID."""
    challenge = '<iframe src="/_Incapsula_Resource?SWUDNSAI=31&xinfo=9"></iframe>'
    _expect(
        _response(status=403, body=challenge, content_type="text/html"),
        "imperva",
        "challenge",
    )
    denied = "<title>Request unsuccessful</title><p>Incapsula incident ID: 12345</p>"
    _expect(
        _response(status=403, body=denied, content_type="text/html"),
        "imperva",
        "denied",
    )
    assert detect_block(
        _response(body="<p>Protected by Imperva.</p>", cookies={"visid_incap_1": "x"})
    ) is None


def test_perimeterx() -> None:
    """PerimeterX captcha or _pxAppId with a denied title."""
    for captcha in ('<div id="px-captcha"></div>', "<style>#px-captcha{}</style>"):
        _expect(
            _response(status=403, body=captcha, content_type="text/html"),
            "perimeterx",
            "captcha",
        )
    denied = (
        "<html><head><title>Access Denied</title></head>"
        "<body><script>window._pxAppId='PX123';</script></body></html>"
    )
    _expect(
        _response(status=403, body=denied, content_type="text/html"),
        "perimeterx",
        "denied",
    )
    normal = (
        "<html><head><title>Welcome</title></head>"
        "<body><script>window._pxAppId='PX123';</script></body></html>"
    )
    assert detect_block(
        _response(body=normal, content_type="text/html", cookies={"_px3": "abc"})
    ) is None


def test_kasada() -> None:
    """Kasada sends x-kpsdk headers with 403 or 429."""
    _expect(
        _response(status=429, headers={"X-KPSDK-CT": "abc"}),
        "kasada",
        "challenge",
    )
    _expect(
        _response(status=403, headers={"x-kpsdk-cd": "abc"}),
        "kasada",
        "challenge",
    )
    assert detect_block(
        _response(status=200, headers={"x-kpsdk-ct": "abc"}, body="<h1>Hello</h1>")
    ) is None


def test_aws_waf() -> None:
    """AWS WAF sets x-amzn-waf-action with 202 or 405."""
    _expect(
        _response(status=202, headers={"X-Amzn-Waf-Action": "challenge"}),
        "aws_waf",
        "challenge",
    )
    _expect(
        _response(status=405, headers={"x-amzn-waf-action": "captcha"}),
        "aws_waf",
        "captcha",
    )
    assert detect_block(
        _response(status=200, headers={"x-amzn-waf-action": "challenge"})
    ) is None
    assert detect_block(_response(status=202, headers={})) is None


def test_checks_known_only_by_their_page() -> None:
    """booking.com and hyatt.com send the script of AWS and Kasada, a browser shows no headers."""
    aws = (
        "<title></title><script src='/__challenge_x/challenge.js'></script>"
        "<div id='challenge-container'></div><script>AwsWafIntegration.getToken()</script>"
        "<noscript><h1>JavaScript is disabled</h1></noscript>"
    )
    kasada = "<script>window.KPSDK={}</script><script src='/1/2/ips.js?x=1'></script>"
    html = {"content-type": "text/html"}
    _expect(_response(status=202, headers=html, body=aws), "aws_waf", "challenge")
    _expect(_response(status=202, headers={}, body=aws), "aws_waf", "challenge")
    _expect(_response(status=429, headers={}, body=kasada), "kasada", "challenge")
    logo = f"<title>realtor.com</title><p>Your request could not be processed.</p>{kasada}"
    _expect(_response(status=429, headers={}, body=logo), "kasada", "challenge")
    hint = f"{kasada}<noscript>Please enable JavaScript</noscript>"
    _expect(_response(status=200, headers=html, body=hint), "kasada", "challenge")
    shop = f"<h1>Shoes</h1><p>{'text ' * 20}</p>{kasada}"
    assert detect_block(_response(status=200, headers=html, body=shop)) is None
    assert detect_block(_response(status=200, headers=html, body=aws + "x" * 20_000)) is None


def test_rate_limit_and_retry_after() -> None:
    """429 maps to rate_limit and parses Retry-After in both forms."""
    block = _expect(_response(status=429), "unknown", "rate_limit")
    assert block.retry_after is None
    block = _expect(
        _response(status=429, headers={"Retry-After": "120"}),
        "unknown",
        "rate_limit",
    )
    assert block.retry_after == 120.0
    future = datetime.now(timezone.utc) + timedelta(seconds=60)
    block = _expect(
        _response(status=429, headers={"Retry-After": format_datetime(future, usegmt=True)}),
        "unknown",
        "rate_limit",
    )
    assert block.retry_after is not None
    assert 50.0 <= block.retry_after <= 61.0
    block = _expect(
        _response(status=429, headers={"Retry-After": "soon"}),
        "unknown",
        "rate_limit",
    )
    assert block.retry_after is None
    block = _expect(
        _response(status=429, headers={"Retry-After": "-30"}),
        "unknown",
        "rate_limit",
    )
    assert block.retry_after == 0.0
    block = _expect(
        _response(
            status=429,
            body="<p>Error code: 1015</p>",
            headers={"Retry-After": "30", "server": "cloudflare"},
            content_type="text/html",
        ),
        "cloudflare",
        "rate_limit",
        "1015",
    )
    assert block.retry_after == 30.0


def test_generic_status_rules() -> None:
    """403 HTML/empty is denied; 403 JSON, 401, 404 and 5xx are not blocks."""
    _expect(_response(status=403, body="<h1>Forbidden</h1>", content_type="text/html"),
            "unknown", "denied")
    _expect(_response(status=403), "unknown", "denied")
    assert detect_block(
        _response(
            status=403,
            body='{"error":"forbidden"}',
            content_type="application/json",
        )
    ) is None
    assert detect_block(
        _response(status=403, body='{"error":"forbidden"}')
    ) is None
    assert detect_block(
        _response(status=401, body='{"error":"unauthorized"}',
                  content_type="application/json")
    ) is None
    assert detect_block(_response(status=404, body="<h1>Not found</h1>",
                                  content_type="text/html")) is None
    assert detect_block(_response(status=503, body="<h1>Maintenance</h1>",
                                  content_type="text/html")) is None
    assert detect_block(_response(status=500, body="<h1>Oops</h1>",
                                  content_type="text/html")) is None


def test_harmless_keyword_copy() -> None:
    """A 200 page that merely talks about block phrases is not a block."""
    body = (
        "<html><body><h1>Help</h1>"
        "<p>Access denied? Just a moment... We will verify you are human.</p>"
        "<p>Cloudflare challenges protect sites from bots.</p></body></html>"
    )
    assert detect_block(_response(body=body, content_type="text/html")) is None


def test_long_pages_that_only_mention_a_block() -> None:
    """Articles and normal protected pages are content, whatever words they use."""
    text = "<p>words</p>" * 2000
    for extra in (
        "Sorry, you have been blocked",
        "<code>window._cf_chl_opt = {}</code>",
        '<script src="/_Incapsula_Resource?SWJIYLWA=719d"></script>',
        "<style>#px-captcha{display:none}</style>",
        "Access Denied, Reference #18.2, errors.edgesuite.net",
    ):
        body = f"<html><title>Shop</title>{text}{extra}</html>"
        assert detect_block(_response(body=body, content_type="text/html")) is None, extra


def test_error_codes_of_other_sites() -> None:
    """A site's own error number is not a Cloudflare code."""
    page = _response(status=404, body="Error code: 1010", headers={"server": "nginx"})
    assert detect_block(page) is None
    api = _response(body='{"error_code":1015}', content_type="application/json")
    assert detect_block(api) is None


def test_normal_pages_behind_a_vendor() -> None:
    """Pages that reached the visitor are content, in HTTP engines and in browsers."""
    beacon = '<html><script src="/_Incapsula_Resource?SWJIYLWA=719d"></script><h1>Shop</h1></html>'
    ticket = "<html><h1>Help</h1><p>Access Denied? Quote Reference #42 to us.</p></html>"
    for body in (beacon, ticket):
        assert detect_block(_response(body=body, content_type="text/html")) is None, body
        assert detect_block(_response(body=body)) is None, body
    filler = "<p>words</p>" * 2000
    for extra in ("window._cf_chl_opt = {}", '<div id="px-captcha">', beacon, ticket):
        page = f"<html><title>Blog</title>{filler}{extra}</html>"
        assert detect_block(_response(body=page)) is None, extra
    for status, body, form in (
        (200, '{"error_code": 1006}', "text/plain"),
        (200, '{"error_code": 1006}', "application/json"),
        (200, "Error 1015: invalid coupon", "text/plain"),
        (404, "<h1>Not found</h1><p>MySQL error 1006</p>", "text/html"),
        (403, '{"success": false, "error_code": 1020}', "application/json"),
        (404, beacon, "text/html"),
        (403, beacon.replace("Shop", "Members only"), "application/json"),
        (404, "Error 1010", "text/plain"),
    ):
        assert detect_block(_cloudflare(status=status, body=body, content_type=form)) is None, body
    for status, body in (
        (404, "<title>Attention Required - Page Missing</title>"),
        (404, "<h1>Not found</h1><p>Sorry, you have been blocked</p>"),
    ):
        nginx = {"content-type": "text/html", "server": "nginx"}
        assert detect_block(_response(status=status, headers=nginx, body=body)) is None, body
    for about in (
        "<p>Cloudflare sets window._cf_chl_opt in its checks.</p>",
        "<p>Then it says: Sorry, you have been blocked</p>",
        "<style>#px-captcha{display:none}</style>",
    ):
        assert detect_block(_response(body=f"<title>Blog</title>{about}")) is None, about
    short = "<html><p>Error 1006: connection closed</p></html>"
    assert detect_block(_response(body=short)) is None
    order = _cloudflare(status=403, body="<p>Order error 1006</p>", content_type="text/html")
    assert str(detect_block(order)) == "unknown denied", "the shop refused it, not Cloudflare"


def test_short_cloudflare_error_in_a_browser() -> None:
    """A browser wraps Cloudflare's plain text error in a small page of its own."""
    body = '<html><head></head><body><pre style="x">error code: 1006</pre></body></html>'
    _expect(_response(body=body), "cloudflare", "ip_ban", "1006")
    styled = body.replace("<head>", "<head><style>body{margin:0}</style>")
    _expect(_response(body=styled), "cloudflare", "ip_ban", "1006")
    for text, kind, code in (
        ("Error 1020", "denied", "1020"),
        ("error_code: 1015", "rate_limit", "1015"),
    ):
        page = _cloudflare(status=403, body=text, content_type="text/plain")
        _expect(page, "cloudflare", kind, code)


def test_akamai_check_pages() -> None:
    """adidas.com sends Akamai's check with status 200; its name alone on a page is no check."""
    check = (
        "<html><body><script src='/a/b?v=1&amp;t=2'></script>"
        '<div id="sec-if-cpt-container"><p>Powered and protected by</p></div></body></html>'
    )
    wait = '<script>xhr.open("POST", "/_sec/verify?provider=interstitial", false);</script>'
    html = {"content-type": "text/html"}
    for body in (check, wait):
        for status in (200, 428):
            _expect(_response(status=status, headers=html, body=body), "akamai", "challenge")
    for body in (check.replace('"sec-if-cpt-container"', "'sec-if-cpt-container'"), wait):
        filled = body + f"<script>{'x;' * 9000}</script>"
        # A browser gives no headers, and there a check may have grown large.
        for status, headers in ((428, html), (403, html), (200, {}), (403, {})):
            _expect(_response(status=status, headers=headers, body=filled), "akamai", "challenge")
    article = "<h1>Akamai</h1><p>The page has an element sec-if-cpt-container.</p>"
    assert detect_block(_response(status=200, headers=html, body=article)) is None


def test_imperva_script_page() -> None:
    """A refused page that holds only Imperva's script is its check; one with text is not."""
    script = '<html><head></head><body><script src="/_Incapsula_Resource?SWJ=7"></script>{}</body>'
    bare = _response(status=403, body=script.format(""), content_type="text/html")
    _expect(bare, "imperva", "challenge")
    page = _response(status=403, body=script.format("Members only"), content_type="text/html")
    assert str(detect_block(page)) == "unknown denied"


def test_large_captcha_in_a_browser() -> None:
    """DataDome and PerimeterX checks count in a browser whatever their size."""
    filler = f"<style>{'a{b:c}' * 4000}</style>"
    datadome = "<script>var dd={'rt':'c','host':'geo.captcha-delivery.com'}</script>"
    human = "<title>Access to this page has been denied</title><div id='px-captcha'></div>"
    press = "<title>Human Verification</title><div id='px-captcha'></div>"
    for body, vendor in ((datadome, "datadome"), (human, "perimeterx"), (press, "perimeterx")):
        _expect(_response(body=f"<html>{body}{filler}</html>"), vendor, "captcha")


def test_large_challenge_in_a_browser() -> None:
    """A challenge page that scripts made large is still one when a browser gives no status."""
    parts = "<script>window._cf_chl_opt={cType:'managed'}</script>"
    parts += '<script src="/cdn-cgi/challenge-platform/h/g/orchestrate/chl_page/v1"></script>'
    body = f"<html><style>{'a{b:c}' * 4000}</style>{parts}</html>"
    _expect(_response(body=body), "cloudflare", "challenge")


def test_small_imperva_challenge() -> None:
    """Imperva sends its challenge as a tiny page with status 200."""
    body = '<html><iframe id="main-iframe" src="/_Incapsula_Resource?SWUDNSAI=31"></iframe></html>'
    _expect(_response(body=body, content_type="text/html"), "imperva", "challenge")
    refused = body.replace("?SWUDNSAI=31", "?CWUDNSAI=23&amp;edet=15&amp;cinfo=0")
    for status in (200, 403):
        _expect(_response(status=status, body=refused), "imperva", "denied")


def test_imperva_interruption_page() -> None:
    """Imperva's newest check comes with status 200 and a text for visitors without scripts."""
    check = (
        "<html><head><noscript>\n<title>Pardon Our Interruption</title></noscript>"
        "<script>window.reeseSkipExpirationCheck = true;</script></head>"
        "<body><h1>Pardon Our Interruption</h1><p>made us think you were a bot</p></body></html>"
    )
    for status in (200, 403):
        _expect(
            _response(status=status, body=check, content_type="text/html"), "imperva", "challenge"
        )
    _expect(_response(body=check), "imperva", "challenge")
    article = "<title>How to fix it</title><h1>What does Pardon Our Interruption mean?</h1>"
    assert detect_block(_response(body=article, content_type="text/html")) is None


def test_large_check_pages() -> None:
    """A check with a success status is found in a page of any size, an article about it is not."""
    filler = f"<style>{'a{}' * 20_000}</style>"
    akamai = '<div id="sec-if-cpt-container" role="main"></div>'
    for check, vendor in (
        (f"<title>Pardon Our Interruption</title>{filler}", "imperva"),
        (f"<html>{filler}{akamai}</html>", "akamai"),
    ):
        for headers in ({"content-type": "text/html"}, {}):
            _expect(_response(body=check, headers=headers), vendor, "challenge")
    article = f"<h1>What is sec-if-cpt-container?</h1>{filler}"
    assert detect_block(_response(body=article, content_type="text/html")) is None


def test_json_checks_with_any_content_type() -> None:
    """Some servers send the JSON of a check as plain text, or do not say what it is."""
    datadome = '{"url":"https://geo.captcha-delivery.com/captcha/?initialCid=A&cid=b&t=fe"}'
    for headers in (
        {"content-type": "application/json"}, {"content-type": "text/plain"},
        {"content-type": "text/html"}, {},
    ):
        block = detect_block(_response(status=403, body=datadome, headers=headers))
        assert block is not None and block.vendor == "datadome", (headers, block)


def test_google() -> None:
    """Google's captcha and its page that only runs a script are no search results."""
    script = '<noscript><meta content="0;url=/httpservice/retry/enablejs?sei=1"></noscript>'
    retry = '<a href="/search?q=lamp&amp;emsg=SG_REL&amp;sei=1">here</a>'
    empty = f"<title>Google Search</title>{script}{retry}<script>{'x;' * 40_000}</script>"
    nothing = f"<title>lamp - Google Search</title>{script}<p>No page has your words.</p>"
    results = f"<title>lamp - Google Search</title>{script}<h3 class=a>A lamp</h3>"
    for url, status, body, kind in (
        ("https://www.google.com/search?q=lamp", 200, empty, "challenge"),
        ("https://www.google.co.uk/search?q=lamp", 200, empty, "challenge"),
        ("https://www.google.com/search?q=lamp", 200, results, None),
        ("https://www.google.com/search?q=lamp", 200, nothing, None),
        ("https://www.google.com/sorry/index?continue=a", 429, "<html>robot</html>", "captcha"),
        ("https://www.google.com/maps", 200, empty, None),
        ("https://notgoogle.com/search?q=lamp", 200, empty, None),
        ("https://not-google.com/search?q=lamp", 200, empty, None),
        ("https://example.test/?u=https://www.google.com/sorry/", 200, empty, None),
    ):
        for headers in ({"content-type": "text/html"}, {}):
            answer = replace(_response(status=status, body=body, headers=headers), url=url)
            if kind:
                _expect(answer, "google", kind)
            else:
                assert detect_block(answer) is None, (url, body[:60])


def test_content_type_gate() -> None:
    """Signals in a JSON body do not trigger HTML rules."""
    body = '<script>window._cf_chl_opt={cType:"managed"}</script>'
    assert detect_block(
        _response(body=body, content_type="application/json")
    ) is None
    assert detect_block(
        _response(body=body, content_type="image/png")
    ) is None


def test_body_scan_limit() -> None:
    """Signals past the first 200 KB are ignored."""
    body = "a" * 200_001 + "_cf_chl_opt"
    assert detect_block(_response(body=body, content_type="text/html")) is None


def test_large_body_is_fast() -> None:
    """A 5 MB benign body is handled well under 50 ms."""
    body = "x" * 5_000_000
    response = _response(body=body, content_type="text/html")
    start = time.perf_counter()
    block = detect_block(response)
    elapsed = time.perf_counter() - start
    assert block is None
    assert elapsed < 0.050, f"took {elapsed * 1000:.1f} ms"


def main() -> None:
    """Run every check in this file, without network or optional extras."""
    for name, check in list(globals().items()):
        if name.startswith("test_") and callable(check):
            check()
    print("Detect checks passed.")


if __name__ == "__main__":
    main()
