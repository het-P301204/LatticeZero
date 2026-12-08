"""The single bounded HEAD / request: redirects are reported, never followed; headers are capped."""

from latticezero.native import tls
from latticezero.scanner.probe import parse_hsts

from .conftest import raw_tls_server


def _head(port, pki, **kw):
    return tls.probe(
        "127.0.0.1",
        port,
        host="localhost",
        sni="localhost",
        groups=["X25519"],
        ca_file=str(pki.ca),
        http_head=True,
        io_timeout=5,
        **kw,
    )


def test_redirect_reported_not_followed(test_pki):
    resp = (
        b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://elsewhere.example/next\r\n"
        b"Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n"
        b"Set-Cookie: session=SECRET\r\nContent-Length: 0\r\n\r\n"
    )
    with raw_tls_server(test_pki, resp) as (port, stats):
        r = _head(port, test_pki)
    assert r.observation["ok"]
    assert r.http["status"] == 301 and r.http["error"] is None
    assert r.http["headers"]["location"] == "https://elsewhere.example/next"
    assert "set-cookie" not in r.http["headers"]  # cookies are never kept
    assert stats["connections"] == 1  # no second connection: redirect not followed
    req = stats["requests"][0]
    assert req.startswith(b"HEAD / HTTP/1.1\r\n") and b"Host: localhost:" in req
    hsts = parse_hsts(r.http["headers"]["strict-transport-security"])
    assert hsts == {"present": True, "max_age": 63072000, "include_subdomains": True, "preload": True}


def test_header_size_cap(test_pki):
    huge = (
        b"HTTP/1.1 200 OK\r\n"
        + b"".join(b"X-Pad-%d: %s\r\n" % (i, b"a" * 1000) for i in range(100))
        + b"\r\n"
    )
    with raw_tls_server(test_pki, huge) as (port, _stats):
        r = _head(port, test_pki)
    assert r.observation["ok"]
    assert r.http["error"] and "64 KiB" in r.http["error"]
    assert r.http["headers"] == {}
    assert r.http["status"] == 200
    assert r.http["bytes_read"] < 64 * 1024 + 20_000  # stopped shortly after the cap


def test_garbage_response(test_pki):
    with raw_tls_server(test_pki, b"not http at all\r\n\r\n") as (port, _stats):
        r = _head(port, test_pki)
    assert r.http["status"] is None and r.http["error"] == "No valid HTTP response received"


def test_hsts_parsing_edge_cases():
    assert parse_hsts(None)["present"] is False
    assert parse_hsts('max-age="31536000"')["max_age"] == 31536000
    assert parse_hsts("max-age=abc")["max_age"] is None
    assert parse_hsts("max-age=10, max-age=99999999")["max_age"] == 10  # first header wins
    assert parse_hsts("MAX-AGE=5; INCLUDESUBDOMAINS")["include_subdomains"] is True
