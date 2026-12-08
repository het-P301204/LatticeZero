import math
import time

import pytest

from latticezero.bench import runner as bench
from latticezero.bench.env import environment
from latticezero.bench.stats import percentile, summarize
from latticezero.config import get_settings
from latticezero.crypto import engine
from latticezero.jobs import JobCancelled, JobContext


def ctx(seconds: float = 120) -> JobContext:
    return JobContext("test", time.monotonic() + seconds)


# ---- stats ---------------------------------------------------------------------------------------


def test_stats_hand_computed():
    s = summarize([2, 4, 4, 4, 5, 5, 7, 9])
    assert s["n"] == 8 and s["min"] == 2 and s["max"] == 9
    assert s["mean"] == 5
    assert s["median"] == 4.5
    # sample variance = 32 / 7
    assert s["stdev"] == pytest.approx(math.sqrt(32 / 7))
    # p95: position 0.95 * 7 = 6.65 -> 7 + 0.65 * (9 - 7)
    assert s["p95"] == pytest.approx(8.3)


def test_stats_single_and_two_samples():
    one = summarize([3.5])
    assert one["stdev"] == 0.0 and one["p95"] == 3.5 and one["median"] == 3.5
    two = summarize([1.0, 3.0])
    assert two["stdev"] == pytest.approx(math.sqrt(2))
    assert two["p95"] == pytest.approx(2.9)


def test_percentile_edges_and_errors():
    assert percentile([1, 2, 3, 4, 5], 0) == 1
    assert percentile([1, 2, 3, 4, 5], 100) == 5
    assert percentile([1, 2, 3, 4, 5], 50) == 3
    with pytest.raises(ValueError):
        summarize([])
    with pytest.raises(ValueError):
        percentile([1], 101)


def test_environment_fields():
    env = environment()
    assert {"platform", "machine", "cpu", "cpu_count", "python", "providers"} <= env.keys()
    assert env["cpu"] and {p["id"] for p in env["providers"]} == {"pyca", "openssl-evp"}


# ---- runner per category -------------------------------------------------------------------------


def run(category, algorithms, iterations=3, warmup=1, payload=None, **kw):
    cfg, _ = bench.normalise_config(category, algorithms, iterations, warmup, payload)
    out = bench.BenchOutput()
    bench.execute(cfg, ctx(), out, **kw)
    return cfg, out


def test_kem_category():
    _, out = run("kem", ["ML-KEM-512", "ML-KEM-768"])
    ops = {(m.algorithm, m.operation) for m in out.measurements}
    assert ops == {
        (a, o) for a in ("ML-KEM-512", "ML-KEM-768") for o in ("keygen", "encapsulate", "decapsulate")
    }
    for m in out.measurements:
        assert m.stats["n"] == 3 and len(m.samples) == 3 and m.stats["min"] > 0 and m.unit == "ms"
    assert bench.MEMORY_NOTE in out.notes


def test_signature_category_with_payload():
    algs = ["ML-DSA-44", "Ed25519", "ECDSA-P256", "RSA-PSS-3072"]
    _, out = run("signature", algs, iterations=2, warmup=0, payload=4096)
    assert {m.operation for m in out.measurements} == {"keygen", "sign", "verify"}
    assert {m.algorithm for m in out.measurements} == set(algs)
    assert {s["algorithm"]: s["signature"] for s in out.sizes}["Ed25519"] == 64


def test_key_agreement_category():
    _, out = run("key_agreement", ["X25519", "ECDH-P256"], iterations=2)
    assert {(m.algorithm, m.operation) for m in out.measurements} == {
        (a, o) for a in ("X25519", "ECDH-P256") for o in ("keygen", "derive")
    }
    sizes = {s["algorithm"]: s for s in out.sizes}
    assert sizes["X25519"]["public_key"] == 32 and sizes["X25519"]["shared_secret"] == 32
    assert sizes["ECDH-P256"]["public_key"] == 65 and sizes["ECDH-P256"]["shared_secret"] == 32


def test_symmetric_category_throughput():
    _, out = run(
        "symmetric", ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305"], iterations=2, payload=64 * 1024
    )
    assert len(out.measurements) == 6
    for m in out.measurements:
        assert m.throughput_mib_s and m.throughput_mib_s > 0
        expected = (64 * 1024 / 1048576) / (m.stats["mean"] / 1000)
        assert m.throughput_mib_s == pytest.approx(expected)


def test_tls_category_uses_handshake_and_records_bytes():
    calls = []

    def fake(endpoint, profile):
        calls.append((endpoint, profile))
        return {
            "ok": True,
            "handshake_ms": 1.5 if profile == "classical" else 2.5,
            "bytes_sent": 500,
            "bytes_received": 1800,
            "group": "x25519" if profile == "classical" else "X25519MLKEM768",
        }

    _, out = run("tls", ["classical", "hybrid"], iterations=3, warmup=1, handshake=fake)
    assert all(c[0] == "hybrid" for c in calls) and len(calls) == 2 * (3 + 1)
    by = {m.algorithm: m for m in out.measurements}
    assert by["hybrid"].stats["median"] == 2.5 and by["classical"].operation == "handshake"
    summary = {t["algorithm"]: t for t in out.tls_summary}
    assert summary["hybrid"]["group"] == "X25519MLKEM768" and summary["hybrid"]["bytes_received"] == 1800


def test_tls_failures_are_reported_not_fabricated():
    _, out = run("tls", ["hybrid"], handshake=lambda e, p: {"ok": False, "error_code": "connect_failed"})
    assert out.measurements == []
    assert any("no successful handshake" in n for n in out.notes)


# ---- limits, cancellation ------------------------------------------------------------------------


def test_slow_slh_dsa_variants_get_fewer_iterations():
    _, out = run("signature", ["SLH-DSA-SHA2-128s"], iterations=7, warmup=0)
    sign = next(m for m in out.measurements if m.operation == "sign")
    assert sign.stats["n"] == 5
    assert any("SLH-DSA-SHA2-128s sign" in n and "limited to 5" in n for n in out.notes)


def test_clamping(monkeypatch):
    monkeypatch.setattr(get_settings(), "max_bench_iterations", 7)
    cfg, requested = bench.normalise_config("signature", ["Ed25519", "Ed25519"], 500, 99, 1)
    assert cfg.iterations == 7 and cfg.warmup == 50 and cfg.payload_bytes == 16
    assert cfg.algorithms == ["Ed25519"] and requested["iterations"] == 500
    assert any("Iterations clamped" in n for n in cfg.notes)
    big, _ = bench.normalise_config("symmetric", ["AES-256-GCM"], 1, 0, 10**9)
    assert big.payload_bytes == 16 * 1024 * 1024
    kem, _ = bench.normalise_config("kem", ["ML-KEM-768"], 1, 0, 5)
    assert kem.payload_bytes is None


def test_cancel_before_start():
    cfg, _ = bench.normalise_config("kem", ["ML-KEM-768"], 3, 0, None)
    c = ctx()
    c.cancel()
    out = bench.BenchOutput()
    with pytest.raises(JobCancelled):
        bench.execute(cfg, c, out)
    assert out.measurements == []


def test_cancel_midway_keeps_partial_results():
    cfg, _ = bench.normalise_config("kem", ["ML-KEM-768"], 3, 0, None)
    c = ctx()
    out = bench.BenchOutput()
    with pytest.raises(JobCancelled):
        bench.execute(cfg, c, out, on_measurement=lambda m: c.cancel())
    assert len(out.measurements) == 1


def test_time_budget_exhausted_skips_with_note():
    cfg, _ = bench.normalise_config("kem", ["ML-KEM-768"], 3, 0, None)
    cfg.time_budget_s = 0.0
    out = bench.BenchOutput()
    bench.execute(cfg, ctx(), out)
    assert out.measurements == [] and any("time budget" in n for n in out.notes)


def test_progress_reaches_one():
    seen = []
    run("kem", ["ML-KEM-768"], on_progress=seen.append)
    assert seen[-1] == 1.0 and all(0 <= p <= 1 for p in seen)


# ---- sizes vs reference --------------------------------------------------------------------------


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_kem_measured_sizes_match_specs(alg):
    cfg, _ = bench.normalise_config("kem", [alg], 1, 0, None)
    out = bench.BenchOutput()
    bench._tasks_for(cfg, alg, out, None)
    s, spec = out.sizes[0], engine.SPECS[alg]
    assert (s["public_key"], s["ciphertext"], s["shared_secret"]) == (
        spec.public_key,
        spec.ciphertext,
        spec.shared_secret,
    )
    assert s["source"] == "measured" and s["private_key_encoding"]


@pytest.mark.parametrize(
    "alg", [a for a in engine.PQC_SIGNATURE_ALGORITHMS if "256s" not in a and "192s" not in a]
)
def test_signature_measured_sizes_match_specs(alg):
    cfg, _ = bench.normalise_config("signature", [alg], 1, 0, 64)
    out = bench.BenchOutput()
    bench._tasks_for(cfg, alg, out, None)
    s, spec = out.sizes[0], engine.SPECS[alg]
    assert (s["public_key"], s["signature"]) == (spec.public_key, spec.signature)


def test_reference_sizes_emitted_for_pqc_only():
    _, out = run("signature", ["ML-DSA-44", "Ed25519"], iterations=1, warmup=0)
    assert [r["algorithm"] for r in out.reference_sizes] == ["ML-DSA-44"]
    assert (
        out.reference_sizes[0]["source"] == "FIPS 204 Table 2" and out.reference_sizes[0]["signature"] == 2420
    )
