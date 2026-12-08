"""Scan API end to end with a monkeypatched resolver and TLS probe (no internet)."""

import json
import time

import pytest

from latticezero.config import get_settings
from latticezero.models import Scan
from latticezero.native import tls
from latticezero.scanner import ssrf
from latticezero.scanner.demo import _cert, _obs

from .test_assessment import GOOD_HTTP

PUBLIC_IP = "93.184.215.14"


class FakeProbe:
    """Stands in for native.tls.probe: records every IP it is asked to connect to."""

    def __init__(self, hybrid=True, delay=0.0):
        self.calls: list[tuple[str, int, str | None, tuple]] = []
        self.hybrid, self.delay = hybrid, delay

    def __call__(
        self,
        ip,
        port,
        *,
        sni=None,
        groups,
        min_version="TLSv1.2",
        max_version="TLSv1.3",
        http_head=False,
        **kw,
    ):
        time.sleep(self.delay)
        self.calls.append((ip, port, sni, tuple(groups)))
        spec = type("Spec", (), {"groups": tuple(groups)})
        cert = _cert(sni or ip, "EC", 256, 90)
        if max_version in ("TLSv1.0", "TLSv1.1"):
            o = _obs(spec, ip, sni or ip, cert, error_code="tls_alert", error="protocol_version")
        elif (
            groups[0] in tls.HYBRID_GROUPS
            and len(groups) == 1
            and not (self.hybrid and groups[0] == "X25519MLKEM768")
        ):
            o = _obs(spec, ip, sni or ip, cert, error_code="tls_alert", error="handshake_failure")
        else:
            g = "X25519MLKEM768" if (self.hybrid and "X25519MLKEM768" in groups) else "x25519"
            v = max_version if min_version == max_version else "TLSv1.3"
            c = "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" if v == "TLSv1.2" else "TLS_AES_256_GCM_SHA384"
            o = _obs(spec, ip, sni or ip, cert, group=g, version=v, cipher=c, ms=5.0, sent=400, recv=900)
        o["target"]["port"] = port
        return tls.ProbeResult(o, dict(GOOD_HTTP) if http_head and o["ok"] else None)


@pytest.fixture
def fake(monkeypatch):
    fp = FakeProbe()
    monkeypatch.setattr(tls, "probe", fp)
    monkeypatch.setattr(tls, "available", lambda: True)
    monkeypatch.setattr(ssrf, "resolve_host", lambda h, p: [PUBLIC_IP])
    return fp


def _wait(client, sid, timeout=15):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        body = client.get(f"/api/v1/scans/{sid}").json()
        if body["status"] not in ("queued", "running"):
            return body
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


def _submit(client, target="https://example.com/some/path?x=1", **extra):
    r = client.post("/api/v1/scans", json={"target": target, "authorized": True, **extra})
    assert r.status_code == 202, r.text
    assert r.json()["status"] == "queued"
    return r.json()["id"]


def test_full_scan_flow(client, fake):
    sid = _submit(client)
    scan = _wait(client, sid)
    assert scan["status"] == "completed" and scan["error"] is None
    assert scan["target"] == "https://example.com" and scan["host"] == "example.com"
    assert scan["ip"] == PUBLIC_IP and scan["resolved_ips"] == [PUBLIC_IP]
    assert scan["pqc_status"] == "hybrid_confirmed"
    assert scan["tls"]["negotiated_group"] == "X25519MLKEM768"
    assert scan["http"]["hsts"]["present"] is True
    ids = [p["id"] for p in scan["probes"]]
    assert ids[:2] == ["hybrid-preferred", "classical-only"] and len(ids) <= 9
    assert "hybrid-x25519mlkem768" not in ids  # not needed when the browser-like offer was hybrid
    assert {"tls12-support", "tls11-support", "tls10-support"} <= set(ids)
    assert all(ip == PUBLIC_IP for ip, *_ in fake.calls)
    assert all(sni == "example.com" for _, _, sni, _ in fake.calls)
    assert scan["readiness"]["max_score"] == 100 and scan["readiness"]["coverage"] == 100
    assert any("edge" in x for x in scan["limitations"])
    for key in (
        "id",
        "target",
        "host",
        "port",
        "resolved_ips",
        "ip",
        "status",
        "error",
        "created_at",
        "started_at",
        "finished_at",
        "duration_ms",
        "scanner_version",
        "is_demo",
        "pqc_status",
        "probes",
        "tls",
        "http",
        "findings",
        "readiness",
        "limitations",
    ):
        assert key in scan
    # readiness and migration endpoints
    r = client.get(f"/api/v1/readiness/{sid}")
    assert r.status_code == 200 and r.json() == scan["readiness"]
    plan = client.get(f"/api/v1/migration/{sid}").json()
    assert plan["scan_id"] == sid and [s["id"] for s in plan["stages"]] == [1, 2, 3, 4, 5, 6]
    # list
    items = client.get("/api/v1/scans?limit=100").json()["items"]
    summary = next(i for i in items if i["id"] == sid)
    assert summary["score"] == scan["readiness"]["score"]
    assert summary["band"] == scan["readiness"]["band"]["id"]
    assert set(summary) == {
        "id",
        "target",
        "host",
        "status",
        "pqc_status",
        "score",
        "coverage",
        "band",
        "created_at",
        "finished_at",
        "is_demo",
    }


def test_rows_persisted(client, fake, db):
    sid = _submit(client, "example.org")
    _wait(client, sid)
    db.expire_all()
    scan = db.get(Scan, sid)
    assert len(scan.observations) == len(scan.result["probes"])
    assert scan.readiness is not None and scan.recommendations and scan.findings
    assert scan.negotiated_group == "X25519MLKEM768"


def test_dns_rebinding_uses_validated_ip_only(client, monkeypatch):
    fp = FakeProbe()
    answers = iter([[PUBLIC_IP], ["127.0.0.1"], ["10.0.0.1"]])
    calls = []

    def resolver(host, port):
        calls.append(host)
        return next(answers)

    monkeypatch.setattr(tls, "probe", fp)
    monkeypatch.setattr(tls, "available", lambda: True)
    monkeypatch.setattr(ssrf, "resolve_host", resolver)
    sid = _submit(client, "rebind.example.net")
    scan = _wait(client, sid)
    assert scan["status"] == "completed"
    assert calls == ["rebind.example.net"]  # resolved exactly once, at validation time
    assert fp.calls and {ip for ip, *_ in fp.calls} == {PUBLIC_IP}


@pytest.mark.parametrize(
    "body,status,code",
    [
        ({"target": "https://127.0.0.1", "authorized": True}, 400, "target_not_allowed"),
        ({"target": "http://[::1]/", "authorized": True}, 400, "target_not_allowed"),
        ({"target": "2130706433", "authorized": True}, 400, "invalid_target"),
        ({"target": "ftp://example.com", "authorized": True}, 400, "invalid_target"),
        ({"target": "example.com", "port": 8080, "authorized": True}, 400, "port_not_allowed"),
        ({"target": "example.com", "authorized": False}, 422, "validation_error"),
        ({"target": "example.com"}, 422, "validation_error"),
        ({"target": "", "authorized": True}, 422, "validation_error"),
        ({"target": "example.com", "authorized": True, "extra": 1}, 422, "validation_error"),
    ],
)
def test_submission_rejections(client, fake, body, status, code):
    r = client.post("/api/v1/scans", json=body)
    assert r.status_code == status, r.text
    assert r.json()["error"]["code"] == code


def test_private_resolution_rejected_at_submission(client, fake, monkeypatch):
    monkeypatch.setattr(ssrf, "resolve_host", lambda h, p: ["169.254.169.254"])
    r = client.post("/api/v1/scans", json={"target": "metadata.example.com", "authorized": True})
    assert r.status_code == 400 and r.json()["error"]["code"] == "target_not_allowed"
    assert fake.calls == []


def test_connection_failed_scan(client, monkeypatch):
    def refused(ip, port, *, groups, **kw):
        spec = type("Spec", (), {"groups": tuple(groups)})
        return tls.ProbeResult(_obs(spec, ip, "x", None, error_code="connection_refused", error="refused"))

    monkeypatch.setattr(tls, "probe", refused)
    monkeypatch.setattr(tls, "available", lambda: True)
    monkeypatch.setattr(ssrf, "resolve_host", lambda h, p: [PUBLIC_IP])
    scan = _wait(client, _submit(client, "down.example.com"))
    assert scan["status"] == "completed" and scan["pqc_status"] == "connection_failed"
    assert len(scan["probes"]) == 2  # stops after the two primary offers — no hammering
    assert scan["readiness"] is None and scan["findings"] == []
    assert client.get(f"/api/v1/readiness/{scan['id']}").status_code == 404


def test_cancel_delete_and_purge(client, monkeypatch):
    slow = FakeProbe(delay=0.3)
    monkeypatch.setattr(tls, "probe", slow)
    monkeypatch.setattr(tls, "available", lambda: True)
    monkeypatch.setattr(ssrf, "resolve_host", lambda h, p: [PUBLIC_IP])
    sid = _submit(client, "slow.example.com")
    time.sleep(0.4)
    r = client.post(f"/api/v1/scans/{sid}/cancel")
    assert r.status_code == 200 and r.json() == {"id": sid, "status": "cancelled"}
    time.sleep(0.8)
    scan = client.get(f"/api/v1/scans/{sid}").json()
    assert scan["status"] == "cancelled" and scan["readiness"] is None
    assert len(slow.calls) < 8  # stopped early
    assert client.delete(f"/api/v1/scans/{sid}").status_code == 204
    assert client.get(f"/api/v1/scans/{sid}").status_code == 404
    assert client.get("/api/v1/scans/not-a-scan").status_code == 404

    monkeypatch.setattr(tls, "probe", FakeProbe())
    _wait(client, _submit(client, "purge.example.com"))
    client.post("/api/v1/demo/seed")
    r = client.delete("/api/v1/scans")
    assert r.status_code == 200 and r.json()["deleted"] >= 1
    items = client.get("/api/v1/scans?limit=100").json()["items"]
    assert items and all(i["is_demo"] for i in items)  # demo rows survive a history purge
    client.delete("/api/v1/demo")


def test_export_json_and_csv(client, fake):
    sid = _submit(client, "export.example.com")
    _wait(client, sid)
    r = client.get(f"/api/v1/scans/{sid}/export?format=json")
    assert r.status_code == 200 and "attachment" in r.headers["content-disposition"]
    doc = r.json()
    assert doc["schema_version"] == "latticezero.assessment/v1" and doc["assessment_id"] == sid
    assert doc["readiness"]["coverage"] == 100 and doc["recommendations"]
    assert doc["standards_references"]
    r = client.get(f"/api/v1/scans/{sid}/export?format=csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    lines = r.text.strip().splitlines()
    assert lines[0].startswith("scan_id,target,finding_id,severity")
    assert len(lines) - 1 == len(doc["findings"])
    assert client.get(f"/api/v1/scans/{sid}/export?format=xml").status_code == 422


def test_csv_formula_injection_neutralised():
    from latticezero.scanner.export import _cell

    assert _cell("=HYPERLINK(1)") == "'=HYPERLINK(1)" and _cell("@x") == "'@x" and _cell("ok") == "ok"


def test_history_not_persisted_when_disabled(client, fake, db):
    from latticezero.store import set_app_settings

    set_app_settings(db, {"persist_scan_history": False})
    try:
        sid = _submit(client, "ephemeral.example.com")
        scan = _wait(client, sid)
        assert scan["status"] == "completed"  # still retrievable by id for this session
        ids = [i["id"] for i in client.get("/api/v1/scans?limit=100").json()["items"]]
        assert sid not in ids  # but not listed as history
    finally:
        set_app_settings(db, {"persist_scan_history": True})


def test_public_mode_disables_history(client, fake):
    s = get_settings()
    s.mode = "public"
    try:
        assert client.get("/api/v1/scans").json()["error"]["code"] == "disabled_in_public_mode"
        assert client.delete("/api/v1/scans").status_code == 403
        assert client.post("/api/v1/demo/seed").status_code == 403
    finally:
        s.mode = "local"


def test_engine_unavailable(client, monkeypatch):
    monkeypatch.setattr(tls, "available", lambda: False)
    r = client.post("/api/v1/scans", json={"target": "example.com", "authorized": True})
    assert r.status_code == 503 and r.json()["error"]["code"] == "engine_unavailable"


def test_scan_rate_limit(client, fake, monkeypatch):
    from latticezero.security import limiter

    hits = []
    real = limiter.check
    monkeypatch.setattr(
        limiter,
        "check",
        lambda key, bucket, limit, window_s=60.0: (
            hits.append((bucket, limit)) or real(key, bucket, limit, window_s)
        ),
    )
    _submit(client, "rl.example.com")
    assert ("scan", get_settings().scan_rate_per_minute) in hits


def test_demo_seed_and_delete(client):
    r = client.post("/api/v1/demo/seed")
    assert r.status_code == 200 and r.json() == {"seeded": 4}
    assert client.post("/api/v1/demo/seed").json() == {"seeded": 4}  # idempotent: replaces previous demo rows
    items = [i for i in client.get("/api/v1/scans?limit=100").json()["items"] if i["is_demo"]]
    assert len(items) == 4 and all(i["target"].endswith(".demo.invalid") for i in items)
    statuses = {i["pqc_status"] for i in items}
    assert {"hybrid_confirmed", "classical_only"} <= statuses
    full = client.get(f"/api/v1/scans/{items[0]['id']}").json()
    assert full["limitations"][0].startswith("Demonstration data")
    assert json.dumps(full).count("synthetic") >= 1
    plan = client.get(f"/api/v1/migration/{items[0]['id']}").json()
    assert sum(len(s["recommendations"]) for s in plan["stages"]) > 0
    assert client.delete("/api/v1/demo").json()["deleted"] >= 4
    assert not [i for i in client.get("/api/v1/scans?limit=100").json()["items"] if i["is_demo"]]


def test_public_mode_refuses_single_scan_delete(client, fake):
    sid = _submit(client, "keep.example.com")
    _wait(client, sid)
    s = get_settings()
    s.mode = "public"
    try:
        r = client.delete(f"/api/v1/scans/{sid}")
        assert r.status_code == 403 and r.json()["error"]["code"] == "disabled_in_public_mode"
    finally:
        s.mode = "local"
    assert client.get(f"/api/v1/scans/{sid}").status_code == 200


def test_demo_reseed_does_not_duplicate_activity(client, db):
    from latticezero.models import ActivityEvent

    def demo_events():
        db.expire_all()
        return db.query(ActivityEvent).filter(ActivityEvent.is_demo.is_(True)).count()

    client.post("/api/v1/demo/seed")
    once = demo_events()
    client.post("/api/v1/demo/seed")
    assert demo_events() == once
    client.delete("/api/v1/demo")
