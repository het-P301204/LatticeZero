"""HTTP hardening: client identification, rate-limit table bounds, Host and cross-site checks."""

import ipaddress
import threading
from types import SimpleNamespace

import pytest

from latticezero import security
from latticezero.config import get_settings
from latticezero.errors import ApiError
from latticezero.scanner import ssrf


def _scope(peer: str, *headers: tuple[str, str]) -> dict:
    return {
        "type": "http",
        "client": (peer, 1234),
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers],
    }


@pytest.fixture
def compose_proxies(monkeypatch):
    monkeypatch.setattr(get_settings(), "trusted_proxy_cidrs", ["127.0.0.1/32", "10.0.0.0/8"])


def test_client_ip_ignores_forwarded_for_from_untrusted_peers():
    s = _scope("203.0.113.5", ("X-Forwarded-For", "198.51.100.1"))
    assert security.client_ip(s) == "203.0.113.5"


def test_client_ip_takes_rightmost_untrusted_hop(compose_proxies):
    # An edge proxy appended the real client (203.0.113.9) after a value the client invented.
    s = _scope("127.0.0.1", ("X-Forwarded-For", "198.51.100.1, 203.0.113.9"))
    assert security.client_ip(s) == "203.0.113.9"
    # Trusted hops on the right are skipped.
    s = _scope("127.0.0.1", ("X-Forwarded-For", "203.0.113.77, 10.0.0.1"))
    assert security.client_ip(s) == "203.0.113.77"
    # Several header lines form one chain.
    s = _scope("10.1.2.3", ("X-Forwarded-For", "198.51.100.1"), ("X-Forwarded-For", "203.0.113.4"))
    assert security.client_ip(s) == "203.0.113.4"


@pytest.mark.parametrize("xff", [None, "", "not-an-ip", "203.0.113.9, junk", "10.0.0.1"])
def test_client_ip_falls_back_to_the_peer(compose_proxies, xff):
    headers = [("X-Forwarded-For", xff)] if xff is not None else []
    assert security.client_ip(_scope("127.0.0.1", *headers)) == "127.0.0.1"


def test_limit_key_groups_ipv6_by_slash_64():
    a, b = security.limit_key("2001:db8:1:2::1"), security.limit_key("2001:db8:1:2:ffff::9")
    assert a == b == "2001:db8:1:2::/64"
    assert security.limit_key("2001:db8:1:3::1") != a
    assert security.limit_key("::ffff:203.0.113.5") == "203.0.113.5"
    assert security.limit_key("203.0.113.5") == "203.0.113.5"
    # Anything that is not an address shares one bucket, so made-up values cannot be rotated.
    assert security.limit_key("testclient") == security.limit_key("junk-1") == "not-an-address"


def test_rate_limiter_enforces_and_stays_bounded(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(security, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    rl = security.RateLimiter(max_keys=100)
    rl.check("a", "x", 2)
    rl.check("a", "x", 2)
    with pytest.raises(ApiError) as exc:
        rl.check("a", "x", 2)
    assert exc.value.status == 429 and exc.value.headers["Retry-After"]
    # A flood of one-off clients never grows the table past its cap ...
    for i in range(5000):
        rl.check(f"c{i}", "x", 10)
    assert len(rl) <= 100
    # ... and idle clients are dropped once their window has passed.
    clock[0] += 61
    rl.check("late", "x", 10)
    assert len(rl) == 1
    rl.check("a", "x", 2)  # the window for "a" has expired too


def test_unknown_host_is_rejected(client):
    assert client.get("/api/v1/health", headers={"Host": "localhost:3000"}).status_code == 200
    r = client.get("/api/v1/health", headers={"Host": "rebind.attacker.example"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_host"


def test_forwarded_host_is_always_checked(monkeypatch):
    allowed = _scope("127.0.0.1", ("Host", "127.0.0.1:8000"), ("X-Forwarded-Host", "localhost:3000"))
    rebound = _scope("127.0.0.1", ("Host", "127.0.0.1:8000"), ("X-Forwarded-Host", "evil.example:3000"))
    ipv6 = _scope("127.0.0.1", ("Host", "[::1]:8000"))
    assert security._host_allowed(allowed) and security._host_allowed(ipv6)
    assert not security._host_allowed(rebound)
    # The peer address can be rewritten by a server that honours forwarding headers, so the
    # header is checked whoever the peer appears to be.
    assert not security._host_allowed({**rebound, "client": ("203.0.113.5", 1)})
    monkeypatch.setattr(get_settings(), "allowed_hosts", ["*"])
    assert security._host_allowed(rebound)


@pytest.mark.parametrize("site,ok", [("cross-site", False), ("same-site", False), ("same-origin", True),
                                     ("none", True), (None, True)])
def test_cross_site_writes_are_refused(client, site, ok):
    headers = {"Sec-Fetch-Site": site} if site else {}
    r = client.post("/api/v1/kem/keygen", json={}, headers=headers)
    if ok:
        assert r.status_code == 200
    else:
        assert r.status_code == 403 and r.json()["error"]["code"] == "cross_site_request"
    # Reads are unaffected (CORS already keeps their responses from other origins).
    assert client.get("/api/v1/algorithms", headers=headers).status_code == 200


def test_ssrf_blocks_azure_wireserver_and_hides_internal_ranges(monkeypatch):
    assert ssrf.blocked_reason(ipaddress.ip_address("168.63.129.16")) is not None
    monkeypatch.setattr(ssrf, "resolve_host", lambda host, port: ["10.20.30.40"])
    with pytest.raises(ApiError) as exc:
        ssrf.resolve_and_validate(ssrf.ScanTarget(target="https://intranet.example", host="intranet.example",
                                                  port=443, is_ip=False))
    assert exc.value.code == "target_not_allowed"
    assert "10." not in exc.value.message and "private" not in exc.value.message.lower()


def test_dns_lookups_are_bounded(monkeypatch):
    release = threading.Event()

    def stuck(host, port):
        release.wait(10)
        return ["93.184.215.14"]

    monkeypatch.setattr(ssrf, "resolve_host", stuck)
    target = ssrf.ScanTarget(target="https://slow.example", host="slow.example", port=443, is_ip=False)
    try:
        for _ in range(ssrf.DNS_WORKERS):
            with pytest.raises(ApiError) as exc:
                ssrf.resolve_and_validate(target, timeout=0.05)
            assert exc.value.code == "dns_resolution_failed"
        with pytest.raises(ApiError) as exc:
            ssrf.resolve_and_validate(target, timeout=0.05)
        assert exc.value.status == 503 and exc.value.code == "dns_busy"
    finally:
        release.set()
    # Slots come back once the stuck lookups finish.
    for _ in range(100):
        if ssrf._dns_slots.acquire(timeout=0.1):
            ssrf._dns_slots.release()
            break
    assert ssrf.resolve_and_validate(target, timeout=2).ip == "93.184.215.14"


def test_public_mode_hides_demo_removal_and_schema(client, monkeypatch):
    from latticezero.main import create_app

    monkeypatch.setattr(get_settings(), "mode", "public")
    r = client.delete("/api/v1/demo")
    assert r.status_code == 403 and r.json()["error"]["code"] == "disabled_in_public_mode"
    public = create_app()
    assert public.openapi_url is None and public.docs_url is None


def test_uppercase_api_path_cannot_skip_the_host_check(client):
    r = client.get("/API/v1/health", headers={"Host": "rebind.attacker.example"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_host"
