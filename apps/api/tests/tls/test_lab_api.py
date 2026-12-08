"""TLS lab HTTP API against the real lab processes."""

import pytest

pytestmark = pytest.mark.lab


def test_endpoints_and_profiles(client, lab):
    eps = client.get("/api/v1/tls/lab/endpoints").json()
    assert [e["id"] for e in eps] == ["classical", "hybrid", "pq-auth"]
    assert all(e["status"] == "up" and e["port"] == lab.ports[e["id"]] for e in eps)
    profiles = {p["id"]: p for p in client.get("/api/v1/tls/lab/client-profiles").json()}
    assert set(profiles) == {"classical", "hybrid", "hybrid-p256", "hybrid-p384"}
    assert profiles["hybrid"]["groups"] == ["X25519MLKEM768", "X25519"]


def test_handshake_and_compare(client, lab):
    r = client.post("/api/v1/tls/lab/handshake", json={"endpoint_id": "pq-auth", "client_profile": "hybrid"})
    o = r.json()
    assert r.status_code == 200 and o["ok"] and o["group"] == "X25519MLKEM768"
    assert o["certificate"]["public_key_algorithm"] == "ML-DSA-65"
    assert o["target"] == {
        "host": "127.0.0.1",
        "ip": "127.0.0.1",
        "port": lab.ports["pq-auth"],
        "sni": lab.sni,
    }
    r = client.post(
        "/api/v1/tls/lab/handshake", json={"endpoint_id": "pq-auth", "client_profile": "classical"}
    )
    assert r.status_code == 200 and r.json()["ok"] is False and r.json()["error_code"] == "tls_alert"
    cmp_ = client.post("/api/v1/tls/lab/compare", json={}).json()
    assert cmp_["classical"]["group"] == "x25519" and cmp_["hybrid"]["group"] == "X25519MLKEM768"
    assert cmp_["hybrid"]["bytes_sent"] > cmp_["classical"]["bytes_sent"]
    assert client.post("/api/v1/tls/lab/compare").status_code == 200
    bad = client.post("/api/v1/tls/lab/handshake", json={"endpoint_id": "nope", "client_profile": "hybrid"})
    assert bad.status_code == 422


def test_verification(client, lab):
    v = client.get("/api/v1/tls/lab/verification").json()
    assert all("openssl s_client" in c["command"] for c in v["commands"])
    surfaces = {d["surface"]: d for d in v["deployment"]}
    assert set(surfaces) == {"lab_endpoint", "app_frontend", "reverse_proxy", "public_edge"}
    assert surfaces["lab_endpoint"]["status"] == "confirmed_hybrid"
    assert surfaces["public_edge"]["status"] == "unverified"  # never claimed without evidence


def test_lab_down_is_a_result_not_an_error(client, lab):
    from latticezero.config import get_settings

    s = get_settings()
    saved = dict(s.tls_lab_ports)
    import socket

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        closed = sock.getsockname()[1]
    s.tls_lab_ports = {**saved, "hybrid": closed}
    try:
        o = client.post(
            "/api/v1/tls/lab/handshake", json={"endpoint_id": "hybrid", "client_profile": "hybrid"}
        ).json()
        assert o["ok"] is False and o["error_code"] in ("connection_refused", "connect_timeout")
        eps = {e["id"]: e for e in client.get("/api/v1/tls/lab/endpoints").json()}
        assert eps["hybrid"]["status"] == "down"
        v = client.get("/api/v1/tls/lab/verification").json()
        assert next(d for d in v["deployment"] if d["surface"] == "lab_endpoint")["status"] == "unverified"
    finally:
        s.tls_lab_ports = saved


def test_lab_keeps_no_ca_private_keys(lab):
    """The roots sign the leaves once and are then deleted; only leaf keys stay on disk."""
    keys = sorted(p.name for p in lab.out.glob("*.key"))
    assert keys == ["ecdsa.key", "mldsa65.key"]
    assert (lab.out / "ca.crt").read_text().count("BEGIN CERTIFICATE") == 2
