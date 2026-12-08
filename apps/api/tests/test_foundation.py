def test_health(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_capabilities_and_security_headers(client):
    r = client.get("/api/v1/capabilities")
    assert r.status_code == 200
    body = r.json()
    assert {p["id"] for p in body["providers"]} == {"pyca", "openssl-evp"}
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert r.headers["cache-control"] == "no-store"


def test_body_size_limit(client):
    r = client.post("/api/v1/kem/keygen", content=b"x", headers={"content-length": str(10**9)})
    assert r.status_code == 413
    assert r.json()["error"]["code"] == "payload_too_large"


def test_validation_errors_do_not_echo_input(client):
    secret = "SUPERSECRET-d41d8cd98f00b204e9800998ecf8427e"
    fake_pem = f"-----BEGIN PRIVATE KEY-----\n{secret}\n-----END PRIVATE KEY-----\n"
    bodies = [
        {"private_key_pem": [fake_pem], "ciphertext_b64": "AAAA"},  # PEM inside a list: wrong type
        {"private_key_pem": {"pem": fake_pem}, "ciphertext_b64": "AAAA"},  # PEM inside an object
        {"private_key_pem": "x", "ciphertext_b64": "AAAA", "reveal_secret": fake_pem},  # PEM as a bool
        {"private_key_pem": "x", "ciphertext_b64": 12345, "extra": fake_pem},  # PEM in an ignored field
    ]
    for body in bodies:
        r = client.post("/api/v1/kem/decapsulate", json=body)
        assert r.status_code == 422, r.text
        assert r.json()["error"]["code"] == "validation_error"
        assert secret not in r.text and "BEGIN PRIVATE KEY" not in r.text
    # Same guarantee on the manually validated JSON/multipart endpoints.
    r = client.post("/api/v1/signatures/sign", json={"private_key_pem": [fake_pem], "message": "m"})
    assert r.status_code == 422 and secret not in r.text
