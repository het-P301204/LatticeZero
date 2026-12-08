"""Hybrid-TLS lab: endpoint catalogue, client profiles and real handshakes (decision D5).

Lab endpoints are a fixed allow-list taken from configuration (``tls_lab_host`` / ``tls_lab_ports``)
and are reached through this separate code path — the public scanner's SSRF guard would (correctly)
refuse loopback/private lab addresses. Certificates are verified against the runtime-generated lab CA.

Public API used by other modules (keep stable): :func:`handshake`, :func:`endpoints`,
:func:`client_profiles`, :data:`ENDPOINTS`, :data:`CLIENT_PROFILES`.
"""

from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any

from ..config import get_settings
from ..errors import ApiError
from ..native import tls


@dataclass(frozen=True)
class LabEndpoint:
    id: str
    name: str
    description: str
    server_groups: tuple[str, ...]
    certificate_algorithm: str


ENDPOINTS: dict[str, LabEndpoint] = {
    "classical": LabEndpoint(
        "classical",
        "Classical TLS 1.3",
        "Classical-only key exchange (X25519) with an ECDSA P-256 certificate — today's typical baseline.",
        ("X25519",),
        "ECDSA P-256",
    ),
    "hybrid": LabEndpoint(
        "hybrid",
        "Hybrid post-quantum key exchange",
        "Prefers the hybrid groups X25519MLKEM768 and SecP256r1MLKEM768 and falls back to X25519 for "
        "classical clients. Authentication stays classical (ECDSA P-256 certificate).",
        ("X25519MLKEM768", "SecP256r1MLKEM768", "X25519"),
        "ECDSA P-256",
    ),
    "pq-auth": LabEndpoint(
        "pq-auth",
        "Hybrid key exchange + ML-DSA authentication",
        "Accepts only X25519MLKEM768 (no classical fallback) and authenticates with an ML-DSA-65 "
        "certificate issued by an ML-DSA-65 lab CA, so both key establishment and authentication are "
        "post-quantum. Classical-only clients are rejected.",
        ("X25519MLKEM768",),
        "ML-DSA-65",
    ),
}

CLIENT_PROFILES: dict[str, dict[str, Any]] = {
    "classical": {"name": "Classical client (X25519)", "groups": ["X25519"]},
    "hybrid": {
        "name": "Hybrid client (X25519MLKEM768, falls back to X25519)",
        "groups": ["X25519MLKEM768", "X25519"],
    },
    "hybrid-p256": {
        "name": "Hybrid NIST P-256 client (SecP256r1MLKEM768, falls back to X25519)",
        "groups": ["SecP256r1MLKEM768", "X25519"],
    },
    "hybrid-p384": {
        "name": "Hybrid NIST P-384 client (SecP384r1MLKEM1024, falls back to X25519)",
        "groups": ["SecP384r1MLKEM1024", "X25519"],
    },
}


def _lab_ip() -> str:
    host = get_settings().tls_lab_host
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    # Configured service name (e.g. the docker-compose "tls-lab" service) — trusted configuration,
    # never user input. Resolved here and the resulting IP is what the probe connects to.
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ApiError(503, "lab_unavailable", f"TLS lab host {host!r} could not be resolved") from exc
    return infos[0][4][0]


def _port(endpoint_id: str) -> int:
    ports = get_settings().tls_lab_ports
    if endpoint_id not in ports:
        raise ApiError(503, "lab_unavailable", f"No port configured for lab endpoint {endpoint_id!r}")
    return int(ports[endpoint_id])


def _status(ip: str, port: int) -> str:
    try:
        with socket.create_connection((ip, port), timeout=0.5):
            return "up"
    except OSError:
        return "down"


def endpoints() -> list[dict[str, Any]]:
    s = get_settings()
    try:
        ip = _lab_ip()
    except ApiError:
        ip = None
    eps = list(ENDPOINTS.values())
    with ThreadPoolExecutor(max_workers=len(eps)) as pool:
        states = list(pool.map(lambda e: _status(ip, _port(e.id)) if ip else "down", eps))
    return [
        {
            "id": e.id,
            "name": e.name,
            "description": e.description,
            "host": s.tls_lab_host,
            "port": _port(e.id),
            "server_groups": list(e.server_groups),
            "certificate_algorithm": e.certificate_algorithm,
            "status": st,
        }
        for e, st in zip(eps, states, strict=True)
    ]


def client_profiles() -> list[dict[str, Any]]:
    return [{"id": pid, "name": p["name"], "groups": list(p["groups"])} for pid, p in CLIENT_PROFILES.items()]


def handshake(endpoint_id: str, profile_id: str) -> dict[str, Any]:
    """One real TLS 1.3 handshake from ``profile_id`` to lab endpoint ``endpoint_id`` → TLSObservation.

    Raises ApiError(404) for unknown ids. A failed handshake (e.g. pq-auth refusing a classical client,
    or the lab being down) is returned as an observation with ``ok: false`` — it is a result, not an error.
    """
    if endpoint_id not in ENDPOINTS:
        raise ApiError(404, "not_found", f"Unknown lab endpoint {endpoint_id!r}")
    if profile_id not in CLIENT_PROFILES:
        raise ApiError(404, "not_found", f"Unknown client profile {profile_id!r}")
    s = get_settings()
    res = tls.probe(
        _lab_ip(),
        _port(endpoint_id),
        host=s.tls_lab_host,
        sni=s.tls_lab_sni,
        groups=CLIENT_PROFILES[profile_id]["groups"],
        min_version="TLSv1.3",
        max_version="TLSv1.3",
        ca_file=str(s.lab_ca_path),
        verify_name=s.tls_lab_sni,
        connect_timeout=min(s.tls_connect_timeout_s, 3.0),
        io_timeout=min(s.tls_io_timeout_s, 5.0),
    )
    return res.observation


def verification_info(
    hybrid_observation: dict[str, Any] | None, forwarded_proto: str | None
) -> dict[str, Any]:
    """Commands to verify the lab independently, and an honest deployment-surface status table."""
    s = get_settings()
    host = s.tls_lab_host
    ca = s.lab_ca_path.as_posix()

    def cmd(endpoint: str, groups: str) -> str:
        return (
            f"openssl s_client -connect {host}:{_port(endpoint)} -servername {s.tls_lab_sni} "
            f"-CAfile \"{ca}\" -groups {groups} -brief </dev/null"
        )

    commands = [
        {
            "label": "Hybrid endpoint negotiates X25519MLKEM768 (expect 'Negotiated TLS1.3 group: "
                     "X25519MLKEM768')",
            "command": cmd("hybrid", "X25519MLKEM768"),
        },
        {
            "label": "Hybrid endpoint falls back for a classical client (expect 'Peer Temp Key: X25519, 253 "
                     "bits')",
            "command": cmd("hybrid", "X25519"),
        },
        {
            "label": "Classical endpoint ignores the hybrid offer (expect 'Peer Temp Key: X25519, 253 bits')",
            "command": cmd("classical", "X25519MLKEM768:X25519"),
        },
        {
            "label": "pq-auth endpoint rejects a classical-only client (expect 'alert handshake failure ... "
                     "SSL alert number 40')",
            "command": cmd("pq-auth", "X25519"),
        },
        {
            "label": "pq-auth endpoint authenticates with ML-DSA-65 (expect 'Signature type: mldsa65')",
            "command": cmd("pq-auth", "X25519MLKEM768"),  # gitleaks:allow (TLS group name)
        },
    ]
    if (
        hybrid_observation
        and hybrid_observation.get("ok")
        and hybrid_observation.get("group_kind") in ("hybrid_pqc", "pqc")
    ):
        lab = {
            "surface": "lab_endpoint",
            "status": "confirmed_hybrid",
            "evidence": f"Live handshake to the hybrid lab endpoint negotiated {hybrid_observation['group']} "
            f"at {hybrid_observation['measured_at']}.",
        }
    elif hybrid_observation and hybrid_observation.get("ok"):
        lab = {
            "surface": "lab_endpoint",
            "status": "classical",
            "evidence": f"Live handshake negotiated {hybrid_observation.get('group')} (classical).",
        }
    else:
        lab = {
            "surface": "lab_endpoint",
            "status": "unverified",
            "evidence": "The hybrid lab endpoint did not answer: "
            f"{(hybrid_observation or {}).get('error') or 'lab not running'}.",
        }
    proto = (forwarded_proto or "").lower()
    if proto == "http":
        front = {
            "surface": "app_frontend",
            "status": "not_tls",
            "evidence": "This request reached the API over plain HTTP (local mode). The browser-to-app "
            "connection does not use TLS, so no key exchange applies.",
        }
    else:
        front = {
            "surface": "app_frontend",
            "status": "unverified",
            "evidence": "The API cannot observe which group your browser negotiated with the frontend. "
            "Check the browser's security panel or scan the public hostname.",
        }
    return {
        "commands": commands,
        "deployment": [
            lab,
            front,
            {
                "surface": "reverse_proxy",
                "status": "unverified",
                "evidence": "LatticeZero does not configure a reverse proxy. If you deploy behind one, "
                            "verify it "
                "with the openssl commands above pointed at the proxy.",
            },
            {
                "surface": "public_edge",
                "status": "unverified",
                "evidence": "This project is not deployed publicly by default. Use the website scanner "
                            "against "
                "your public hostname to verify its edge.",
            },
        ],
    }
