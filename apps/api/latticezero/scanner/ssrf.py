"""SSRF guard for the public website scanner (decision D6).

``parse_target`` accepts a bare domain, a literal *global* IP, or an ``https://`` / ``http://`` URL
(the host of an ``http://`` URL is still assessed over TLS; paths, queries and fragments are ignored
and never stored). ``resolve_and_validate`` resolves the name once (bounded by a timeout), rejects the
target if **any** resolved address is not globally routable, and returns a pinned IP — the scanner
connects only to that IP, so a DNS answer that changes later (rebinding) cannot redirect the probes.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import idna

from ..config import get_settings
from ..errors import ApiError

MAX_INPUT = 2048
DNS_TIMEOUT_S = 5.0
_SCHEMES = {"https", "http"}
_BLOCKED_SUFFIXES = (
    "localhost",
    "local",
    "localdomain",
    "internal",
    "intranet",
    "lan",
    "home",
    "corp",
    "invalid",
    "test",
    "example",
    "onion",
    "home.arpa",
    "in-addr.arpa",
    "ip6.arpa",
    "alt",
)
_LABEL_RE = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_NUMERIC_LABEL_RE = re.compile(r"^(0x[0-9a-f]*|[0-9]+)$")

_V4_BLOCK = [
    ipaddress.ip_network(n)
    for n in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.88.99.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
    )
]
_V6_BLOCK = [
    ipaddress.ip_network(n)
    for n in (
        "::/128",
        "::1/128",
        "::/96",
        "::ffff:0:0/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/23",
        "2001:db8::/32",
        "2002::/16",
        "3fff::/20",
        "5f00::/16",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
    )
]
_METADATA = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("fd00:ec2::254"),
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("169.254.170.2"),
    ipaddress.ip_address("168.63.129.16"),  # Azure WireServer (a public-looking address)
}
_NAT64_WKP = ipaddress.ip_network("64:ff9b::/96")
_TEREDO = ipaddress.ip_network("2001::/32")
_SIXTOFOUR = ipaddress.ip_network("2002::/16")


@dataclass(frozen=True)
class ScanTarget:
    target: str  # normalised display form: https://host[:port]
    host: str  # IDNA A-label hostname (lower-case) or canonical IP literal
    port: int
    is_ip: bool

    @property
    def sni(self) -> str | None:
        return None if self.is_ip else self.host


@dataclass(frozen=True)
class ResolvedTarget:
    target: ScanTarget
    ip: str  # the single, validated address every probe connects to
    resolved_ips: list[str] = field(default_factory=list)


def _reject(code: str, message: str) -> ApiError:
    return ApiError(400, code, message)


def blocked_reason(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Why an address is not acceptable as a scan destination, or None if it is globally routable."""
    if ip in _METADATA:
        return "cloud metadata address"
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            return "IPv4-mapped IPv6 address"
        if ip in _NAT64_WKP:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            inner = blocked_reason(embedded)
            if inner:
                return f"NAT64 address embedding a non-public IPv4 address ({inner})"
            return None  # DNS64/NAT64 form of a public IPv4 address (IPv6-only networks)
        if ip in _SIXTOFOUR and ip.sixtofour is not None and blocked_reason(ip.sixtofour):
            return "6to4 address embedding a non-public IPv4 address"
        if ip in _TEREDO and ip.teredo is not None:
            return "Teredo tunnel address"
        for net in _V6_BLOCK:
            if ip in net:
                return f"non-public IPv6 range {net}"
        if ip.scope_id:
            return "scoped IPv6 address"
    else:
        for net in _V4_BLOCK:
            if ip in net:
                return f"non-public IPv4 range {net}"
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return "address is not globally routable"
    return None


def _canonical_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)  # strict: no octal/hex/short forms, no leading zeros
    except ValueError:
        return None


def parse_target(raw: str, port: int | None = None) -> ScanTarget:
    """Strictly parse user input into a scan target. Raises ApiError(400) on anything ambiguous."""
    if not isinstance(raw, str):
        raise _reject("invalid_target", "Target must be a string")
    text = raw.strip()
    if not text:
        raise _reject("invalid_target", "Target is empty")
    if len(text) > MAX_INPUT or any(ord(c) < 0x21 or ord(c) == 0x7F for c in text):
        raise _reject("invalid_target", "Target contains whitespace or control characters")
    if "\\" in text:
        raise _reject("invalid_target", "Backslashes are not allowed in targets")
    if "://" in text:
        scheme = text.split("://", 1)[0].lower()
        if scheme not in _SCHEMES:
            raise _reject("invalid_target", "Only https:// (or http://) URLs or bare domains are accepted")
    elif re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d)", text) and not text.startswith("["):
        # e.g. "javascript:", "file:", "mailto:" — but not "host:443"
        raise _reject("invalid_target", "Only https:// (or http://) URLs or bare domains are accepted")
    else:
        text = "https://" + text
    try:
        parts = urlsplit(text)
    except ValueError as exc:
        raise _reject("invalid_target", "Target is not a valid URL") from exc
    netloc = parts.netloc
    if not netloc:
        raise _reject("invalid_target", "Target has no host")
    if "@" in netloc:
        raise _reject("invalid_target", "Credentials (user@host) are not allowed in targets")
    try:
        url_port = parts.port
    except ValueError as exc:
        raise _reject("invalid_target", "Invalid port in target") from exc
    host = parts.hostname or ""
    if url_port is not None and port is not None and url_port != port:
        raise _reject("invalid_target", "Port in the URL and the port field disagree")
    final_port = port if port is not None else (url_port if url_port is not None else 443)
    allowed = get_settings().scanner_allowed_ports
    if final_port not in allowed:
        raise _reject(
            "port_not_allowed",
            f"Port {final_port} is not allowed; allowed ports: {', '.join(map(str, allowed))}",
        )

    if netloc.startswith("["):
        ip = _canonical_ip(host)
        if ip is None or ip.version != 6:
            raise _reject("invalid_target", "Invalid IPv6 literal")
        return _ip_target(ip, final_port)
    if host.endswith("."):
        host = host[:-1]  # one trailing root dot is allowed; "a.." fails label validation below
    ip = _canonical_ip(host)
    if ip is not None:
        return _ip_target(ip, final_port)
    if not host:
        raise _reject("invalid_target", "Target has no host")
    labels = host.split(".")
    if _NUMERIC_LABEL_RE.match(labels[-1]) or all(_NUMERIC_LABEL_RE.match(lb or "x") for lb in labels):
        raise _reject("invalid_target", "Non-canonical IP address notation is not accepted")
    try:
        ascii_host = idna.encode(host, uts46=True, transitional=False).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError, ValueError) as exc:
        raise _reject("invalid_target", "Target is not a valid domain name") from exc
    labels = ascii_host.split(".")
    if len(ascii_host) > 253 or len(labels) < 2 or not all(_LABEL_RE.match(lb) for lb in labels):
        raise _reject("invalid_target", "Target is not a valid public domain name")
    if _NUMERIC_LABEL_RE.match(labels[-1]):
        raise _reject("invalid_target", "Non-canonical IP address notation is not accepted")
    if any(ascii_host == s or ascii_host.endswith("." + s) for s in _BLOCKED_SUFFIXES):
        raise _reject("target_not_allowed", "Special-use and internal domain names cannot be scanned")
    shown = ascii_host if final_port == 443 else f"{ascii_host}:{final_port}"
    return ScanTarget(target=f"https://{shown}", host=ascii_host, port=final_port, is_ip=False)


def _ip_target(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, port: int) -> ScanTarget:
    reason = blocked_reason(ip)
    if reason:
        raise _reject("target_not_allowed", f"Target address is not publicly routable ({reason})")
    host = str(ip)
    hp = f"[{host}]" if ip.version == 6 else host
    shown = hp if port == 443 else f"{hp}:{port}"
    return ScanTarget(target=f"https://{shown}", host=host, port=port, is_ip=True)


# --- resolution ---------------------------------------------------------------------------------
DNS_WORKERS = 4
_dns_pool = ThreadPoolExecutor(max_workers=DNS_WORKERS, thread_name_prefix="lz-dns")
# A lookup that times out keeps its worker until the resolver gives up, and cancel() cannot stop
# it. Count lookups until they really finish and refuse new ones while every worker is taken,
# so slow names cannot build an unbounded queue behind them.
_dns_slots = threading.BoundedSemaphore(DNS_WORKERS)


def resolve_host(host: str, port: int) -> list[str]:
    """All A/AAAA addresses for ``host`` (system resolver). Tests monkeypatch this function."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
    out: list[str] = []
    for family, *_rest, sockaddr in infos:
        if family in (socket.AF_INET, socket.AF_INET6):
            addr = sockaddr[0]
            if addr not in out:
                out.append(addr)
    return out


def resolve_and_validate(target: ScanTarget, timeout: float = DNS_TIMEOUT_S) -> ResolvedTarget:
    """Resolve once, reject if ANY address is non-global, return the pinned IP (IPv4 preferred)."""
    if target.is_ip:
        return ResolvedTarget(target=target, ip=target.host, resolved_ips=[target.host])
    if not _dns_slots.acquire(blocking=False):
        raise ApiError(503, "dns_busy", "The scanner's DNS lookups are busy. Try again in a few seconds.")
    try:
        future = _dns_pool.submit(resolve_host, target.host, target.port)
    except BaseException:
        _dns_slots.release()
        raise
    future.add_done_callback(lambda _f: _dns_slots.release())
    try:
        addrs = future.result(timeout=timeout)
    except FutureTimeout as exc:
        future.cancel()
        raise _reject("dns_resolution_failed", f"DNS resolution for {target.host} timed out") from exc
    except (OSError, UnicodeError) as exc:
        raise _reject("dns_resolution_failed", f"{target.host} could not be resolved") from exc
    parsed = []
    for a in addrs[:32]:
        ip = _canonical_ip(a.split("%", 1)[0]) if isinstance(a, str) else None
        if ip is None:
            raise _reject("target_not_allowed", f"{target.host} resolved to an unparseable address")
        if "%" in a or blocked_reason(ip):
            # Do not say which range: that would turn the scanner into a lookup tool for
            # internal (split-horizon) DNS names.
            raise _reject("target_not_allowed",
                          f"{target.host} resolves to an address that is not publicly routable; scan refused")
        parsed.append(ip)
    if not parsed:
        raise _reject("dns_resolution_failed", f"{target.host} has no A/AAAA records")
    pinned = next((ip for ip in parsed if ip.version == 4), parsed[0])
    return ResolvedTarget(target=target, ip=str(pinned), resolved_ips=[str(ip) for ip in parsed])
