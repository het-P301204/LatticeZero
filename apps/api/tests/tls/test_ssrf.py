"""SSRF guard: strict target parsing and non-global address rejection (decision D6)."""

import socket

import pytest

from latticezero.errors import ApiError
from latticezero.scanner import ssrf


def _code(fn, *a, **kw) -> str:
    with pytest.raises(ApiError) as ei:
        fn(*a, **kw)
    return ei.value.code


@pytest.mark.parametrize(
    "raw,host,port,target",
    [
        ("example.com", "example.com", 443, "https://example.com"),
        ("https://example.com", "example.com", 443, "https://example.com"),
        ("https://Example.COM./path?q=secret#frag", "example.com", 443, "https://example.com"),
        ("http://example.com", "example.com", 443, "https://example.com"),
        ("example.com:443", "example.com", 443, "https://example.com"),
        ("  www.cloudflare.com  ", "www.cloudflare.com", 443, "https://www.cloudflare.com"),
        ("bücher.de", "xn--bcher-kva.de", 443, "https://xn--bcher-kva.de"),
        ("8.8.8.8", "8.8.8.8", 443, "https://8.8.8.8"),
        ("https://[2606:4700:4700::1111]/", "2606:4700:4700::1111", 443, "https://[2606:4700:4700::1111]"),
    ],
)
def test_valid_targets(raw, host, port, target):
    t = ssrf.parse_target(raw)
    assert (t.host, t.port, t.target) == (host, port, target)
    assert "secret" not in t.target and "path" not in t.target  # paths/queries never stored


@pytest.mark.parametrize(
    "raw,code",
    [
        ("", "invalid_target"),
        ("   ", "invalid_target"),
        ("ftp://example.com", "invalid_target"),
        ("file:///etc/passwd", "invalid_target"),
        ("gopher://example.com", "invalid_target"),
        ("javascript:alert(1)", "invalid_target"),
        ("ws://example.com", "invalid_target"),
        ("user@example.com", "invalid_target"),
        ("https://user:pw@example.com", "invalid_target"),
        ("https://example.com@127.0.0.1", "invalid_target"),
        ("exa mple.com", "invalid_target"),
        ("example.com\r\nHost: evil", "invalid_target"),
        ("https://example.com\\@evil.com", "invalid_target"),
        ("localhost", "invalid_target"),  # single label
        ("intranet", "invalid_target"),
        ("foo.localhost", "target_not_allowed"),
        ("printer.local", "target_not_allowed"),
        ("db.internal", "target_not_allowed"),
        ("x.demo.invalid", "target_not_allowed"),
        ("2130706433", "invalid_target"),  # decimal 127.0.0.1
        ("0x7f.1", "invalid_target"),  # hex/short form
        ("0x7f000001", "invalid_target"),
        ("127.1", "invalid_target"),  # short dotted form
        ("0177.0.0.1", "invalid_target"),  # octal
        ("017700000001", "invalid_target"),
        ("1.2.3", "invalid_target"),
        ("１２７.０.０.１", "invalid_target"),  # full-width digits
        ("%31%32%37.0.0.1", "invalid_target"),
        ("a" * 64 + ".com", "invalid_target"),  # label > 63
        (".".join(["a" * 60] * 5) + ".com", "invalid_target"),  # name > 253
        ("-bad.example.com", "invalid_target"),
        ("*.example.com", "invalid_target"),
        ("example..com", "invalid_target"),
        ("example.com:8443", "port_not_allowed"),
        ("https://example.com:22", "port_not_allowed"),
        ("http://example.com:80", "port_not_allowed"),
        ("https://example.com:99999", "invalid_target"),
        ("https://example.com:abc", "invalid_target"),
        ("2001:db8::1", "invalid_target"),  # unbracketed IPv6
    ],
)
def test_rejected_inputs(raw, code):
    assert _code(ssrf.parse_target, raw) == code


def test_port_field_rules():
    assert _code(ssrf.parse_target, "example.com", 8443) == "port_not_allowed"
    assert _code(ssrf.parse_target, "https://example.com:443", 8443) == "invalid_target"  # disagreement
    assert ssrf.parse_target("example.com", 443).port == 443


@pytest.mark.parametrize(
    "ip",
    [
        "127.0.0.1",
        "127.255.255.254",
        "10.0.0.1",
        "172.16.5.4",
        "192.168.1.1",
        "0.0.0.0",
        "0.1.2.3",
        "100.64.0.1",
        "100.127.255.254",  # CGNAT
        "169.254.169.254",
        "169.254.1.1",  # metadata / link-local
        "224.0.0.1",
        "239.255.255.250",
        "255.255.255.255",
        "240.0.0.1",
        "192.0.0.8",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.7",
        "203.0.113.9",
        "192.88.99.1",
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd00:ec2::254",
        "fec0::1",
        "ff02::1",
        "ff0e::1",
        "2001:db8::1",
        "100::1",
        "::ffff:127.0.0.1",
        "::ffff:8.8.8.8",  # IPv4-mapped (rejected outright)
        "::127.0.0.1",
        "::8.8.8.8",  # IPv4-compatible
        "64:ff9b::7f00:1",
        "64:ff9b::a9fe:a9fe",
        "64:ff9b::a00:1",  # NAT64 embedding 127/8, metadata, 10/8
        "64:ff9b:1::1",  # local-use NAT64
        "2002:7f00:1::1",
        "2002:a00:1::1",  # 6to4 embedding loopback / private
        "2001:0:4136:e378:8000:63bf:3fff:fdd2",  # Teredo
    ],
)
def test_blocked_addresses(ip):
    import ipaddress

    assert ssrf.blocked_reason(ipaddress.ip_address(ip)) is not None
    host = f"[{ip}]" if ":" in ip else ip
    assert _code(ssrf.parse_target, f"https://{host}/") in ("target_not_allowed", "invalid_target")


@pytest.mark.parametrize(
    "ip",
    [
        "8.8.8.8",
        "1.1.1.1",
        "104.16.132.229",
        "2606:4700:4700::1111",
        "2a00:1450:4001:80e::200e",
        "64:ff9b::808:808",
    ],
)
def test_global_addresses_allowed(ip):
    import ipaddress

    assert ssrf.blocked_reason(ipaddress.ip_address(ip)) is None


def test_dns_any_private_address_rejects(monkeypatch):
    monkeypatch.setattr(ssrf, "resolve_host", lambda h, p: ["93.184.215.14", "10.0.0.5"])
    assert _code(ssrf.resolve_and_validate, ssrf.parse_target("example.com")) == "target_not_allowed"


@pytest.mark.parametrize(
    "addrs",
    [
        ["127.0.0.1"],
        ["::1"],
        ["169.254.169.254"],
        ["fd00:ec2::254"],
        ["::ffff:10.0.0.1"],
        ["64:ff9b::a9fe:a9fe"],
        ["100.64.1.1"],
        ["fe80::1%3"],
    ],
)
def test_dns_to_internal_rejected(monkeypatch, addrs):
    monkeypatch.setattr(ssrf, "resolve_host", lambda h, p: addrs)
    assert _code(ssrf.resolve_and_validate, ssrf.parse_target("rebind.example.com")) == "target_not_allowed"


def test_dns_pins_ipv4_first(monkeypatch):
    monkeypatch.setattr(ssrf, "resolve_host", lambda h, p: ["2606:4700::6810:84e5", "104.16.132.229"])
    r = ssrf.resolve_and_validate(ssrf.parse_target("example.com"))
    assert r.ip == "104.16.132.229"
    assert r.resolved_ips == ["2606:4700::6810:84e5", "104.16.132.229"]


def test_dns_failure_and_timeout(monkeypatch):
    def boom(h, p):
        raise socket.gaierror("nope")

    monkeypatch.setattr(ssrf, "resolve_host", boom)
    assert _code(ssrf.resolve_and_validate, ssrf.parse_target("nx.example.com")) == "dns_resolution_failed"

    import threading

    gate = threading.Event()
    monkeypatch.setattr(ssrf, "resolve_host", lambda h, p: gate.wait(5) and [])
    try:
        assert (
            _code(ssrf.resolve_and_validate, ssrf.parse_target("slow.example.com"), 0.2)
            == "dns_resolution_failed"
        )
    finally:
        gate.set()
    monkeypatch.setattr(ssrf, "resolve_host", lambda h, p: [])
    assert _code(ssrf.resolve_and_validate, ssrf.parse_target("empty.example.com")) == "dns_resolution_failed"


def test_literal_ip_target_skips_dns(monkeypatch):
    monkeypatch.setattr(
        ssrf, "resolve_host", lambda h, p: pytest.fail("DNS must not be used for IP literals")
    )
    r = ssrf.resolve_and_validate(ssrf.parse_target("1.1.1.1"))
    assert r.ip == "1.1.1.1" and r.target.sni is None
