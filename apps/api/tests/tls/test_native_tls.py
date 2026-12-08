"""Real handshakes against the local TLS lab and local failure modes (no internet)."""

import socket
import threading

import pytest

from latticezero.native import tls
from latticezero.scanner import lab as lab_mod

from .conftest import s_server

pytestmark = pytest.mark.lab


def _probe(lab, endpoint, groups, **kw):
    kw.setdefault("ca_file", str(lab.ca))
    return tls.probe(
        "127.0.0.1",
        lab.ports[endpoint],
        host="localhost",
        sni=lab.sni,
        groups=groups,
        min_version="TLSv1.3",
        io_timeout=5,
        connect_timeout=3,
        **kw,
    ).observation


def test_classical_endpoint_negotiates_x25519(lab):
    o = _probe(lab, "classical", ["X25519"])
    assert o["ok"], o["error"]
    assert o["tls_version"] == "TLSv1.3"
    assert o["group"] == "x25519" and o["group_kind"] == "classical"  # OpenSSL reports lower-case
    assert o["certificate"]["public_key_algorithm"] == "EC" and o["certificate"]["curve"] == "secp256r1"
    assert o["peer_signature_algorithm"] == "ecdsa_secp256r1_sha256"
    assert o["verification"] == {"trusted": True, "code": 0, "message": "ok", "hostname_match": True}
    assert o["handshake_ms"] > 0 and o["bytes_sent"] > 0 and o["bytes_received"] > 0
    assert o["hello_retry"] is False


def test_hybrid_endpoint_hybrid_and_fallback(lab):
    hyb = lab_mod.handshake("hybrid", "hybrid")
    assert hyb["ok"] and hyb["group"] == "X25519MLKEM768" and hyb["group_kind"] == "hybrid_pqc"
    cla = lab_mod.handshake("hybrid", "classical")
    assert cla["ok"] and cla["group"] == "x25519" and cla["group_kind"] == "classical"
    # ML-KEM-768 encapsulation key (1184 B) and ciphertext (1088 B) make the hybrid handshake larger.
    assert hyb["bytes_sent"] > cla["bytes_sent"] + 1000
    assert hyb["bytes_received"] > cla["bytes_received"] + 900
    assert hyb["offered_groups"] == ["X25519MLKEM768", "X25519"]
    p256 = lab_mod.handshake("hybrid", "hybrid-p256")
    assert p256["ok"] and p256["group"] == "SecP256r1MLKEM768"


def test_hello_retry_request_detected(lab):
    # Hybrid profile sends only an X25519MLKEM768 key share; the classical server must ask for X25519.
    o = lab_mod.handshake("classical", "hybrid")
    assert o["ok"] and o["group"] == "x25519" and o["hello_retry"] is True
    p384 = lab_mod.handshake("hybrid", "hybrid-p384")  # server lacks P-384 hybrid → HRR to X25519
    assert p384["ok"] and p384["group"] == "x25519" and p384["hello_retry"] is True


def test_pq_auth_rejects_classical_and_uses_mldsa(lab):
    bad = lab_mod.handshake("pq-auth", "classical")
    assert not bad["ok"] and bad["error_code"] == "tls_alert" and "handshake_failure" in bad["error"]
    assert bad["certificate"] is None
    good = lab_mod.handshake("pq-auth", "hybrid")
    assert good["ok"] and good["group"] == "X25519MLKEM768"
    cert = good["certificate"]
    assert cert["public_key_algorithm"] == "ML-DSA-65" and cert["signature_algorithm"] == "ML-DSA-65"
    assert cert["is_pqc"] is True and cert["public_key_bits"] is None
    assert good["peer_signature_algorithm"] == "mldsa65"
    assert good["verification"]["trusted"] is True  # ML-DSA-65 chain validated by OpenSSL 3.5
    assert good["chain"][0]["signature_algorithm"] == "ML-DSA-65"


def test_untrusted_ca_reported_not_weakened(lab, test_pki):
    o = _probe(lab, "hybrid", ["X25519"], ca_file=str(test_pki.ca))
    assert o["ok"]  # the handshake is observed …
    assert o["verification"]["trusted"] is False  # … but trust is never asserted
    assert o["verification"]["code"] == 20  # unable to get local issuer certificate
    o2 = _probe(lab, "hybrid", ["X25519"], ca_file=None)  # default: public (certifi) roots
    assert o2["verification"]["trusted"] is False


def test_hostname_mismatch(lab):
    o = tls.probe(
        "127.0.0.1",
        lab.ports["classical"],
        sni="wrong.example.org",
        groups=["X25519"],
        ca_file=str(lab.ca),
        min_version="TLSv1.3",
    )
    assert o.observation["ok"]
    assert o.observation["verification"]["hostname_match"] is False


def test_expired_certificate_detected(openssl_bin, test_pki):
    with s_server(openssl_bin, test_pki.expired_cert, test_pki.expired_key) as port:
        o = tls.probe(
            "127.0.0.1", port, sni="localhost", groups=["X25519"], ca_file=str(test_pki.ca)
        ).observation
    assert o["ok"]
    assert o["certificate"]["days_remaining"] < 0
    assert o["verification"]["trusted"] is False
    assert o["verification"]["code"] == 10 and "expired" in o["verification"]["message"]
    assert o["verification"]["hostname_match"] is True


def test_valid_test_pki_trusted(openssl_bin, test_pki):
    with s_server(openssl_bin, test_pki.valid_cert, test_pki.valid_key) as port:
        o = tls.probe(
            "127.0.0.1", port, sni="localhost", groups=["X25519"], ca_file=str(test_pki.ca)
        ).observation
    assert o["ok"] and o["verification"]["trusted"] is True and o["certificate"]["days_remaining"] >= 58


def test_unsupported_group_rejected_by_server(lab):
    o = _probe(lab, "classical", ["SecP384r1MLKEM1024"])
    assert not o["ok"] and o["error_code"] == "tls_alert"
    assert o["bytes_sent"] > 0  # the ClientHello went out; the server refused it


def test_unknown_group_rejected_locally(lab):
    o = _probe(lab, "classical", ["X25519Kyber768Draft00"])
    assert not o["ok"] and o["error_code"] == "client_unsupported_group"
    with pytest.raises(ValueError):
        _probe(lab, "classical", ["X25519:secp256r1"])  # no list-syntax injection


def test_connection_refused():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    o = tls.probe("127.0.0.1", port, sni="localhost", groups=["X25519"], connect_timeout=3).observation
    # Windows retries SYNs to closed loopback ports, so a short connect timeout may fire first.
    assert not o["ok"] and o["error_code"] in ("connection_refused", "connect_timeout")


def test_handshake_timeout_on_silent_server():
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    port = lsock.getsockname()[1]
    accepted = []
    t = threading.Thread(target=lambda: accepted.append(lsock.accept()), daemon=True)
    t.start()
    try:
        o = tls.probe("127.0.0.1", port, sni="localhost", groups=["X25519"], io_timeout=0.5).observation
        assert not o["ok"] and o["error_code"] == "handshake_timeout"
        assert o["bytes_sent"] > 0 and o["bytes_received"] == 0
    finally:
        lsock.close()
        for conn, _ in accepted:
            conn.close()


def test_server_closing_connection():
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    port = lsock.getsockname()[1]

    def serve():
        conn, _ = lsock.accept()
        conn.recv(4096)
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        o = tls.probe("127.0.0.1", port, sni="localhost", groups=["X25519"], io_timeout=3).observation
        assert not o["ok"] and o["error_code"] == "connection_closed"
    finally:
        lsock.close()


def test_overall_deadline_respected():
    import time

    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(1)
    try:
        t0 = time.monotonic()
        o = tls.probe(
            "127.0.0.1",
            lsock.getsockname()[1],
            sni="x.example",
            groups=["X25519"],
            io_timeout=30,
            deadline=time.monotonic() + 0.4,
        ).observation
        assert not o["ok"] and time.monotonic() - t0 < 3
    finally:
        lsock.close()


@pytest.mark.parametrize("bad", ["localhost", "example.com", "127.1", ""])
def test_only_ip_literals_are_connected(bad):
    with pytest.raises(ValueError):
        tls.probe(bad, 443, sni="example.com", groups=["X25519"])


def test_group_kind_classification():
    assert tls.group_kind("X25519MLKEM768") == "hybrid_pqc"
    assert tls.group_kind("SecP384r1MLKEM1024") == "hybrid_pqc"
    assert tls.group_kind("MLKEM768") == "pqc"
    assert tls.group_kind("x25519") == "classical" and tls.group_kind("secp384r1") == "classical"
    assert tls.group_kind(None) == "unknown" and tls.group_kind("brand-new") == "unknown"


def test_lab_endpoint_catalogue(lab):
    eps = {e["id"]: e for e in lab_mod.endpoints()}
    assert set(eps) == {"classical", "hybrid", "pq-auth"}
    assert all(e["status"] == "up" for e in eps.values())
    assert eps["pq-auth"]["certificate_algorithm"] == "ML-DSA-65"
    assert eps["hybrid"]["server_groups"] == ["X25519MLKEM768", "SecP256r1MLKEM768", "X25519"]
