import csv
import io
import sys
import time
import types
import uuid
from datetime import UTC, datetime, timedelta

import pytest

from latticezero.config import get_settings
from latticezero.models import ActivityEvent, BenchmarkRun, Scan

from .helpers import seed_scan

P = "/api/v1"


@pytest.fixture(autouse=True)
def _app(client):
    return client


def wait_done(client, run_id, timeout=90):
    end = time.time() + timeout
    while time.time() < end:
        body = client.get(f"{P}/benchmarks/{run_id}").json()
        if body["status"] in ("completed", "failed", "cancelled"):
            return body
        time.sleep(0.1)
    raise AssertionError("benchmark did not finish")


# ---- benchmarks ----------------------------------------------------------------------------------


def test_benchmark_lifecycle_and_exports(client):
    r = client.post(
        f"{P}/benchmarks",
        json={"category": "kem", "algorithms": ["ML-KEM-768", "ML-KEM-512"], "iterations": 3, "warmup": 1},
    )
    assert r.status_code == 202
    run_id = r.json()["id"]
    body = wait_done(client, run_id)
    assert body["status"] == "completed" and body["progress"] == 1.0
    assert len(body["results"]) == 6
    assert body["results"][0]["stats"]["n"] == 3 and len(body["results"][0]["samples"]) == 3
    assert {s["algorithm"] for s in body["sizes"]} == {"ML-KEM-768", "ML-KEM-512"}
    assert {s["algorithm"]: s["source"] for s in body["reference_sizes"]}["ML-KEM-768"] == "FIPS 203 Table 3"
    assert any("Memory usage of native code" in n for n in body["notes"])
    assert body["environment"]["cpu_count"] and body["config"]["iterations"] == 3

    listing = client.get(f"{P}/benchmarks").json()
    assert listing["total"] >= 1 and run_id in {i["id"] for i in listing["items"]}

    j = client.get(f"{P}/benchmarks/{run_id}/export?format=json")
    assert j.status_code == 200 and j.json()["id"] == run_id
    assert "attachment" in j.headers["content-disposition"]
    c = client.get(f"{P}/benchmarks/{run_id}/export?format=csv")
    rows = list(csv.DictReader(io.StringIO(c.text)))
    assert len(rows) == 6 and {"algorithm", "operation", "median", "p95", "stdev"} <= rows[0].keys()
    assert client.get(f"{P}/benchmarks/{run_id}/export?format=xml").status_code == 422


def test_benchmark_validation(client):
    bad = [
        {"category": "kem", "algorithms": ["ML-DSA-65"], "iterations": 3},
        {"category": "kem", "algorithms": [], "iterations": 3},
        {"category": "kem", "algorithms": ["ML-KEM-768"], "iterations": 0},
        {"category": "kem", "algorithms": ["ML-KEM-768"], "iterations": 501},
        {"category": "symmetric", "algorithms": ["AES-256-GCM"], "iterations": 1, "payload_bytes": 8},
        {"category": "symmetric", "algorithms": ["AES-256-GCM"], "iterations": 1, "payload_bytes": 2**25},
        {"category": "nope", "algorithms": ["x"], "iterations": 1},
    ]
    codes = [client.post(f"{P}/benchmarks", json=b).status_code for b in bad]
    assert codes == [400, 422, 422, 422, 422, 422, 422]
    assert client.post(f"{P}/benchmarks", json=bad[0]).json()["error"]["code"] == "unsupported_algorithm"


def test_benchmark_not_found_and_cancel(client):
    ghost = str(uuid.uuid4())
    assert client.get(f"{P}/benchmarks/{ghost}").status_code == 404
    assert client.post(f"{P}/benchmarks/{ghost}/cancel").status_code == 404
    r = client.post(
        f"{P}/benchmarks",
        json={"category": "signature", "algorithms": ["SLH-DSA-SHAKE-256s"], "iterations": 5, "warmup": 0},
    )
    run_id = r.json()["id"]
    assert client.post(f"{P}/benchmarks/{run_id}/cancel").status_code == 200
    assert wait_done(client, run_id)["status"] == "cancelled"


def test_orphaned_run_cancel_marks_cancelled(client, db):
    run = BenchmarkRun(category="kem", algorithms=["ML-KEM-768"], status="running", config={}, result={})
    db.add(run)
    db.commit()
    r = client.post(f"{P}/benchmarks/{run.id}/cancel")
    assert r.json()["status"] == "cancelled"


def test_tls_benchmark_via_lab_bridge(client, monkeypatch):
    fake = types.ModuleType("latticezero.scanner.lab")
    fake.handshake = lambda e, p: {
        "ok": True,
        "handshake_ms": 1.0,
        "bytes_sent": 100,
        "bytes_received": 200,
        "group": "X25519",
    }
    monkeypatch.setitem(sys.modules, "latticezero.scanner.lab", fake)
    r = client.post(
        f"{P}/benchmarks",
        json={"category": "tls", "algorithms": ["classical", "hybrid"], "iterations": 2, "warmup": 0},
    )
    body = wait_done(client, r.json()["id"])
    assert body["status"] == "completed" and len(body["results"]) == 2
    assert {t["algorithm"] for t in body["tls_summary"]} == {"classical", "hybrid"}


# ---- algorithms ----------------------------------------------------------------------------------


def test_algorithms_endpoints(client):
    items = client.get(f"{P}/algorithms").json()
    assert len(items) >= 11
    one = client.get(f"{P}/algorithms/ML-KEM").json()
    assert one["id"] == "ml-kem" and one["quantum_status"] == "quantum_resistant"
    assert client.get(f"{P}/algorithms/nope").status_code == 404


# ---- settings ------------------------------------------------------------------------------------


def test_settings_roundtrip_validation_and_purge(client, db):
    base = client.get(f"{P}/settings").json()
    assert set(base) == {
        "retention_days",
        "persist_scan_history",
        "default_kem",
        "default_signature",
        "reveal_secrets",
    }
    for bad in (
        {"retention_days": 0},
        {"retention_days": 3651},
        {"retention_days": "x"},
        {"default_kem": "ML-KEM-1"},
        {"default_signature": "foo"},
        {"reveal_secrets": "yes"},
        {"surprise": 1},
    ):
        assert client.put(f"{P}/settings", json=bad).status_code == 422, bad

    old = seed_scan(db, days_old=60, host="old.example")
    old_id = old.id
    keep = seed_scan(db, days_old=60, host="demo-old.example", is_demo=True)
    keep_id = keep.id
    assert client.put(f"{P}/settings", json={"retention_days": 90}).json()["retention_days"] == 90
    assert db.get(Scan, old_id) is not None
    out = client.put(f"{P}/settings", json={"retention_days": 30, "default_kem": "ML-KEM-1024"}).json()
    assert out["retention_days"] == 30 and out["default_kem"] == "ML-KEM-1024"
    db.expire_all()
    assert db.get(Scan, old_id) is None and db.get(Scan, keep_id) is not None  # demo rows survive
    assert client.get(f"{P}/settings").json()["default_kem"] == "ML-KEM-1024"
    client.put(f"{P}/settings", json={"default_kem": "ML-KEM-768"})


def test_settings_put_forbidden_in_public_mode(client, monkeypatch):
    monkeypatch.setattr(get_settings(), "mode", "public")
    r = client.put(f"{P}/settings", json={"retention_days": 10})
    assert r.status_code == 403 and r.json()["error"]["code"] == "disabled_in_public_mode"
    assert client.get(f"{P}/settings").json()["reveal_secrets"] is False


# ---- dashboard -----------------------------------------------------------------------------------


def test_dashboard_empty_state_then_seeded(client, db):
    for model in (Scan, BenchmarkRun, ActivityEvent):
        for row in db.query(model).all():
            db.delete(row)
    db.commit()
    empty = client.get(f"{P}/dashboard").json()
    assert empty["totals"] == {
        "scans": 0,
        "completed_scans": 0,
        "hybrid_confirmed": 0,
        "avg_score": None,
        "avg_coverage": None,
        "benchmark_runs": 0,
    }
    assert empty["recent_scans"] == [] and empty["group_usage"] == [] and empty["has_demo_data"] is False
    assert [b["count"] for b in empty["score_distribution"]] == [0, 0, 0, 0, 0]

    ec = {"public_key_algorithm": "EC", "curve": "secp256r1", "public_key_bits": 256}
    seed_scan(db, score=80, coverage=100, band="advanced_transition", cert=ec, host="a.example")
    seed_scan(
        db,
        score=40,
        coverage=80,
        band="developing",
        pqc="classical_only",
        group="x25519",
        cert={"public_key_algorithm": "RSA", "public_key_bits": 2048},
        host="b.example",
    )
    seed_scan(
        db,
        score=None,
        coverage=None,
        band=None,
        status="failed",
        pqc="connection_failed",
        group=None,
        host="c.example",
    )
    seed_scan(db, score=60, coverage=90, band="transitioning", cert=ec, is_demo=True, host="x.demo.invalid")
    db.add(BenchmarkRun(category="kem", algorithms=[], status="completed", config={}, result={}))
    db.add(ActivityEvent(kind="scan", summary="Scan done"))
    db.commit()

    d = client.get(f"{P}/dashboard").json()
    assert d["totals"] == {
        "scans": 4,
        "completed_scans": 3,
        "hybrid_confirmed": 2,
        "avg_score": 60.0,
        "avg_coverage": 90.0,
        "benchmark_runs": 1,
    }
    dist = {b["band"]: b["count"] for b in d["score_distribution"]}
    assert dist == {
        "early_stage": 0,
        "developing": 1,
        "transitioning": 1,
        "advanced_transition": 1,
        "high_observed_readiness": 0,
    }
    assert d["group_usage"][0] == {"group": "X25519MLKEM768", "count": 2}
    assert {"algorithm": "EC P-256", "count": 2} in d["certificate_algorithms"]
    assert {"algorithm": "RSA 2048", "count": 1} in d["certificate_algorithms"]
    assert len(d["recent_scans"]) == 4 and d["has_demo_data"] is True
    assert d["recent_findings"][0]["id"] == "LZ-KEX-001" and d["recent_findings"][0]["severity"] == "high"
    assert d["activity"][0]["summary"] == "Scan done"
    assert d["recent_scans"][0]["created_at"].endswith("Z")


def test_dashboard_hides_lists_in_public_mode(client, db, monkeypatch):
    seed_scan(db, host="p.example")
    monkeypatch.setattr(get_settings(), "mode", "public")
    d = client.get(f"{P}/dashboard").json()
    assert d["recent_scans"] == [] and d["recent_findings"] == [] and d["totals"]["scans"] >= 1


def test_old_scan_timestamps_are_iso(client, db):
    s = seed_scan(db, host="t.example")
    assert datetime.fromisoformat(
        client.get(f"{P}/dashboard").json()["recent_scans"][0]["created_at"].replace("Z", "+00:00")
    )
    assert s.created_at.astimezone(UTC) > datetime.now(UTC) - timedelta(minutes=5)


def test_queued_run_cancel_is_recorded(client, db, monkeypatch):
    from latticezero.jobs import runner

    run = BenchmarkRun(category="kem", algorithms=["ML-KEM-768"], status="queued", config={}, result={})
    db.add(run)
    db.commit()
    monkeypatch.setattr(runner("benchmarks"), "cancel", lambda run_id: True)  # still waiting in the queue
    r = client.post(f"{P}/benchmarks/{run.id}/cancel")
    assert r.json()["status"] == "cancelled"
    assert client.get(f"{P}/benchmarks/{run.id}").json()["finished_at"]


def test_dashboard_leaves_out_scans_run_with_history_off(client, db):
    before = client.get(f"{P}/dashboard").json()
    scan = seed_scan(db, host="ephemeral.example")
    scan.result = {**(scan.result or {}), "ephemeral": True}
    db.commit()
    after = client.get(f"{P}/dashboard").json()
    assert after["totals"] == before["totals"]
    assert all(s["id"] != scan.id for s in after["recent_scans"])
    assert all(f["scan_id"] != scan.id for f in after["recent_findings"])


def test_capabilities_report_the_saved_reveal_setting(client, db):
    from latticezero.store import set_app_settings

    set_app_settings(db, {"reveal_secrets": False})
    try:
        assert client.get(f"{P}/capabilities").json()["features"]["reveal_secrets"] is False
    finally:
        set_app_settings(db, {"reveal_secrets": True})
    assert client.get(f"{P}/capabilities").json()["features"]["reveal_secrets"] is True
