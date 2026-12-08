"""Fixtures for TLS / scanner tests: the real TLS lab, a throw-away test PKI, and small local servers.

The lab is started once per session from ``services/tls-lab/lab.py`` on test ports (default
18441-18443, override with ``LZ_TEST_LAB_PORT_BASE``) in a temporary directory, and torn down after.
No test here touches the internet unless marked ``network`` and ``LZ_TEST_NETWORK=1``.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import ssl
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from latticezero.config import REPO_ROOT, get_settings
from latticezero.native.openssl import native

LAB_SCRIPT = REPO_ROOT / "services" / "tls-lab" / "lab.py"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port: int, timeout: float = 15.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
        time.sleep(0.05)
    return False


@pytest.fixture(scope="session")
def openssl_bin() -> str:
    n = native()
    if not n.available or not n.openssl_bin:
        pytest.skip("OpenSSL >= 3.5 (library and CLI) not available")
    return n.openssl_bin


@dataclass
class Lab:
    out: Path
    ca: Path
    ports: dict[str, int]
    sni: str


@pytest.fixture(scope="session")
def lab(openssl_bin, tmp_path_factory) -> Lab:
    base = int(os.environ.get("LZ_TEST_LAB_PORT_BASE", "18441"))
    ports = {"classical": base, "hybrid": base + 1, "pq-auth": base + 2}
    out = tmp_path_factory.mktemp("tls-lab")
    sni = "lab.latticezero.test"
    proc = subprocess.Popen(
        [
            sys.executable,
            str(LAB_SCRIPT),
            "--out",
            str(out),
            "--bind",
            "127.0.0.1",
            "--sni",
            sni,
            "--openssl",
            openssl_bin,
            "--ports",
            ",".join(f"{k}={v}" for k, v in ports.items()),
            "--stop-on-stdin-eof",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    lines: list[str] = []
    reader = threading.Thread(target=lambda: lines.extend(proc.stdout), daemon=True)
    reader.start()
    end = time.monotonic() + 90
    while time.monotonic() < end and not any(line.startswith("READY") for line in lines):
        if proc.poll() is not None:
            pytest.fail(f"TLS lab exited early: {proc.stderr.read()[-2000:]}")
        time.sleep(0.1)
    if not any(line.startswith("READY") for line in lines):
        proc.kill()
        pytest.fail("TLS lab did not become ready")
    s = get_settings()
    saved = (s.tls_lab_host, s.tls_lab_ports, s.tls_lab_sni, s.tls_lab_ca_file)
    s.tls_lab_host, s.tls_lab_ports, s.tls_lab_sni, s.tls_lab_ca_file = (
        "127.0.0.1",
        dict(ports),
        sni,
        out / "ca.crt",
    )
    try:
        yield Lab(out=out, ca=out / "ca.crt", ports=ports, sni=sni)
    finally:
        s.tls_lab_host, s.tls_lab_ports, s.tls_lab_sni, s.tls_lab_ca_file = saved
        with contextlib.suppress(OSError):
            proc.stdin.close()  # --stop-on-stdin-eof: clean shutdown of the supervisor and its s_servers
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            state = out / "lab-state.json"
            if state.exists():
                for ep in json.loads(state.read_text())["endpoints"].values():
                    with contextlib.suppress(OSError):
                        os.kill(ep["pid"], 9)


# --- throw-away PKI (pyca) for expiry / untrusted / HTTP tests --------------------------------
@dataclass
class Pki:
    ca: Path
    valid_cert: Path
    valid_key: Path
    expired_cert: Path
    expired_key: Path


def _name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


@pytest.fixture(scope="session")
def test_pki(tmp_path_factory) -> Pki:
    d = tmp_path_factory.mktemp("pki")
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (
        x509.CertificateBuilder()
        .subject_name(_name("LatticeZero Test CA"))
        .issuer_name(_name("LatticeZero Test CA"))
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=800))
        .not_valid_after(now + timedelta(days=800))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True
        )
        .sign(ca_key, hashes.SHA256())
    )

    def leaf(not_before, not_after):
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(_name("localhost"))
            .issuer_name(ca.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        return cert, key

    def write(name, cert, key):
        c, k = d / f"{name}.crt", d / f"{name}.key"
        c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        k.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
        )
        return c, k

    (d / "ca.crt").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    vc, vk = write("valid", *leaf(now - timedelta(days=1), now + timedelta(days=60)))
    ec_, ek = write("expired", *leaf(now - timedelta(days=400), now - timedelta(days=10)))
    return Pki(ca=d / "ca.crt", valid_cert=vc, valid_key=vk, expired_cert=ec_, expired_key=ek)


@contextlib.contextmanager
def s_server(openssl: str, cert: Path, key: Path, groups: str = "X25519"):
    """Run ``openssl s_server -www`` on a free loopback port for the duration of the block."""
    port = free_port()
    proc = subprocess.Popen(
        [
            openssl,
            "s_server",
            "-accept",
            f"127.0.0.1:{port}",
            "-www",
            "-cert",
            str(cert),
            "-key",
            str(key),
            "-groups",
            groups,
            "-quiet",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert wait_port(port), "s_server did not start"
        yield port
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@contextlib.contextmanager
def raw_tls_server(pki: Pki, response: bytes, accept_limit: int = 5):
    """Tiny TLS server for HTTP-behaviour tests (test fixture only — the probe under test never uses
    Python's ssl module). Replies with ``response`` to the first request on each connection."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pki.valid_cert, pki.valid_key)
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(5)
    lsock.settimeout(10)
    port = lsock.getsockname()[1]
    stats = {"connections": 0, "requests": []}

    def serve():
        for _ in range(accept_limit):
            try:
                conn, _ = lsock.accept()
            except OSError:
                return
            stats["connections"] += 1
            try:
                with ctx.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(5)
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = tls.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    stats["requests"].append(data)
                    tls.sendall(response)
            except (OSError, ssl.SSLError):
                continue

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        yield port, stats
    finally:
        lsock.close()
        t.join(timeout=5)
