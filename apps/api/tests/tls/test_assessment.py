"""Deterministic analysis: pqc_status, findings, readiness model and migration roadmap (pure functions)."""

import copy
import json
import re

import pytest

from latticezero.scanner import findings, migration, readiness
from latticezero.scanner import probe as P
from latticezero.scanner.demo import _cert, _fixtures, _obs, _probe

S, V = P.HYBRID_SINGLES, P.VERSION_PROBES
IP, HOST = "192.0.2.50", "unit.example.com"
CERT = _cert(HOST, "EC", 256, 200)
GCM = "TLS_AES_256_GCM_SHA384"
ALERT = {"error_code": "tls_alert", "error": "Server sent TLS alert handshake_failure (40)"}
TIMEOUT = {"error_code": "handshake_timeout", "error": "Timed out"}
CONNFAIL = {"error_code": "connect_timeout", "error": "TCP connect timed out"}
GOOD_HTTP = {
    "status": 200,
    "error": None,
    "headers": {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "x-content-type-options": "nosniff",
        "content-security-policy": "frame-ancestors 'none'",
    },
}


def ok(spec, group, version="TLSv1.3", cipher=GCM, cert=CERT, **kw):
    return _probe(
        spec,
        _obs(
            spec,
            IP,
            HOST,
            cert,
            group=group,
            version=version,
            cipher=cipher,
            ms=10.0,
            sent=300,
            recv=900,
            **kw,
        ),
    )


def fail(spec, err):
    return _probe(spec, _obs(spec, IP, HOST, CERT, **err))


def full(hp_group="X25519MLKEM768", singles=("ok", "alert", "alert"), versions=None, x_single=None):
    """A complete probe set; ``singles`` for (P256, P384) ... first item is X25519MLKEM768-only if run."""
    versions = versions or {"TLSv1.2": "ok", "TLSv1.1": "alert", "TLSv1.0": "alert"}
    probes = [ok(P.HYBRID_PREFERRED, hp_group), ok(P.CLASSICAL_ONLY, "x25519")]
    if x_single is not None:
        probes.append(
            ok(S["X25519MLKEM768"], "X25519MLKEM768")
            if x_single == "ok"
            else fail(S["X25519MLKEM768"], ALERT if x_single == "alert" else TIMEOUT)
        )
    for name, st in zip(("SecP256r1MLKEM768", "SecP384r1MLKEM1024"), singles[1:], strict=True):
        probes.append(ok(S[name], name) if st == "ok" else fail(S[name], ALERT if st == "alert" else TIMEOUT))
    for v, st in versions.items():
        if st == "ok":
            probes.append(
                ok(
                    V[v],
                    "x25519",
                    version="TLSv1" if v == "TLSv1.0" else v,
                    cipher="TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                )
            )
        else:
            probes.append(fail(V[v], ALERT if st == "alert" else TIMEOUT))
    return probes


def analyze(probes, http=GOOD_HTTP):
    return P.analyze(probes, http, ip=IP, port=443, resolved_ips=[IP])


# --- pqc_status -----------------------------------------------------------------------------------
def test_pqc_status_hybrid_confirmed():
    assert P.derive_pqc_status(full()) == "hybrid_confirmed"


def test_pqc_status_hybrid_only_when_offered_alone():
    probes = full(hp_group="x25519", singles=("-", "ok", "alert"), x_single="alert")
    assert P.derive_pqc_status(probes) == "hybrid_confirmed"
    ids = {f["id"] for f in findings.evaluate(analyze(probes))}
    assert "LZ-KEX-003" in ids and "LZ-KEX-001" not in ids


def test_pqc_status_classical_only_requires_explicit_rejections():
    probes = full(hp_group="x25519", singles=("-", "alert", "alert"), x_single="alert")
    assert P.derive_pqc_status(probes) == "classical_only"


def test_pqc_status_hybrid_not_negotiated_when_rejection_unproven():
    probes = full(hp_group="x25519", singles=("-", "alert", "alert"), x_single="timeout")
    assert P.derive_pqc_status(probes) == "hybrid_not_negotiated"
    f = next(f for f in findings.evaluate(analyze(probes)) if f["id"] == "LZ-KEX-001")
    assert f["confidence"] == "medium"


def test_pqc_status_tls12_only_is_classical_only():
    probes = [
        ok(
            P.HYBRID_PREFERRED, "secp256r1", version="TLSv1.2", cipher="TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        ),
        ok(P.CLASSICAL_ONLY, "secp256r1", version="TLSv1.2"),
    ]
    assert P.derive_pqc_status(probes) == "classical_only"


def test_pqc_status_failures():
    assert (
        P.derive_pqc_status([fail(P.HYBRID_PREFERRED, CONNFAIL), fail(P.CLASSICAL_ONLY, CONNFAIL)])
        == "connection_failed"
    )
    assert (
        P.derive_pqc_status([fail(P.HYBRID_PREFERRED, TIMEOUT), ok(P.CLASSICAL_ONLY, "x25519")])
        == "inconclusive"
    )
    unsupported = {"error_code": "client_unsupported_group", "error": "no"}
    assert P.derive_pqc_status([fail(P.HYBRID_PREFERRED, unsupported)]) == "unsupported_test"
    assert P.derive_pqc_status([]) == "inconclusive"


def test_connection_failed_has_no_score():
    r = analyze([fail(P.HYBRID_PREFERRED, CONNFAIL), fail(P.CLASSICAL_ONLY, CONNFAIL)], None)
    assert r["pqc_status"] == "connection_failed"
    assert readiness.assess(r) is None and findings.evaluate(r) == []
    assert migration.build_recommendations(r, [], host=HOST, port=443) == []
    assert any("No TLS connection" in x for x in r["limitations"])


def test_inconclusive_hybrid_clienthello_failure_finding():
    r = analyze(
        [
            fail(P.HYBRID_PREFERRED, {"error_code": "connection_closed", "error": "closed"}),
            ok(P.CLASSICAL_ONLY, "x25519"),
        ]
    )
    assert r["pqc_status"] == "inconclusive"
    assert "LZ-KEX-005" in {f["id"] for f in findings.evaluate(r)}


# --- tls summary ------------------------------------------------------------------------------------
def test_tls_summary_versions_and_groups():
    r = analyze(full())
    t = r["tls"]
    assert t["versions"] == {
        "TLSv1.3": "supported",
        "TLSv1.2": "supported",
        "TLSv1.1": "not_supported",
        "TLSv1.0": "not_supported",
    }
    assert t["negotiated_group"] == "X25519MLKEM768" and t["classical_group"] == "x25519"
    assert t["hybrid_groups"] == {
        "X25519MLKEM768": "negotiated",
        "SecP256r1MLKEM768": "not_negotiated",
        "SecP384r1MLKEM1024": "not_negotiated",
    }
    r2 = analyze(full(versions={"TLSv1.2": "ok", "TLSv1.1": "timeout", "TLSv1.0": "alert"}))
    assert r2["tls"]["versions"]["TLSv1.1"] == "error"


# --- readiness -----------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "score,band",
    [
        (0, "early_stage"),
        (24, "early_stage"),
        (25, "developing"),
        (49, "developing"),
        (50, "transitioning"),
        (74, "transitioning"),
        (75, "advanced_transition"),
        (89, "advanced_transition"),
        (90, "high_observed_readiness"),
        (100, "high_observed_readiness"),
    ],
)
def test_band_edges(score, band):
    assert readiness.band_for(score)["id"] == band


def test_band_out_of_range():
    with pytest.raises(ValueError):
        readiness.band_for(101)


def test_model_shape():
    assert [c["max_points"] for c in readiness.CATEGORIES] == [35, 20, 20, 10, 10, 5]
    ids = [d.id for c in readiness.CATEGORIES for d in c["checks"]]
    assert len(ids) == len(set(ids))


def _cat(ready, cid):
    return next(c for c in ready["categories"] if c["id"] == cid)


def test_full_marks_except_pq_auth():
    ready = readiness.assess(analyze(full(singles=("-", "ok", "ok"))))
    assert ready["coverage"] == 100
    assert ready["score"] == 95  # 100 minus post-quantum authentication (classical certificate)
    assert ready["band"]["id"] == "high_observed_readiness"
    assert _cat(ready, "authentication")["missing"] == 5  # AU-05 + AU-06: classical certificate
    for c in ready["categories"]:
        assert c["awarded"] + c["missing"] + c["unknown"] == c["max_points"]
        assert c["confidence"] == "high"


def test_unknown_is_not_fail_and_reduces_coverage():
    probes = full()
    unknown = readiness.assess(analyze(probes, {"status": None, "headers": {}, "error": "timeout"}))
    failed = readiness.assess(analyze(probes, {"status": 200, "headers": {}, "error": None}))
    hu, hf = _cat(unknown, "http"), _cat(failed, "http")
    assert (hu["awarded"], hu["missing"], hu["unknown"]) == (0, 0, 5)
    assert (hf["awarded"], hf["missing"], hf["unknown"]) == (0, 5, 0)
    assert unknown["score"] == failed["score"]
    assert unknown["coverage"] == 95 and failed["coverage"] == 100
    assert {c["status"] for c in hu["checks"]} == {"unknown"}
    assert hu["confidence"] == "low" and hu["unknowns"]
    assert not hu["recommendations"]  # no remediation advice for what was not observed


def test_coverage_math_multiple_unknowns():
    probes = full(versions={"TLSv1.2": "timeout", "TLSv1.1": "timeout", "TLSv1.0": "timeout"})
    ready = readiness.assess(analyze(probes, None))
    # unknown: PR-02 (4) + PR-03 (4) + SY-02 (4) + HTTP (5) = 17
    assert ready["coverage"] == 83
    assert sum(c["unknown"] for c in ready["categories"]) == 17
    assert _cat(ready, "protocol")["confidence"] == "medium"


def test_partial_scores():
    probes = full(hp_group="x25519", singles=("-", "ok", "alert"), x_single="alert")
    ready = readiness.assess(
        analyze(
            probes, {"status": 200, "error": None, "headers": {"strict-transport-security": "max-age=600"}}
        )
    )
    ke = {c["id"]: c for c in _cat(ready, "key_establishment")["checks"]}
    assert (
        ke["KE-01"]["status"] == "fail" and ke["KE-02"]["status"] == "partial" and ke["KE-02"]["awarded"] == 2
    )
    ht = {c["id"]: c for c in _cat(ready, "http")["checks"]}
    assert ht["HT-01"]["status"] == "partial" and ht["HT-01"]["awarded"] == 1


def test_demo_fixture_scores_span_bands():
    bands = set()
    for fx in _fixtures():
        ready = readiness.assess(
            P.analyze(fx["probes"], fx["http"], ip=fx["ip"], port=443, resolved_ips=[fx["ip"]])
        )
        bands.add(ready["band"]["id"])
        assert 0 <= ready["score"] <= ready["coverage"] <= 100
    assert {"early_stage", "developing", "high_observed_readiness"} <= bands


# --- findings ------------------------------------------------------------------------------------------
def test_findings_shape_and_references():
    fx = _fixtures()[2]  # legacy portal: many issues
    r = P.analyze(fx["probes"], fx["http"], ip=fx["ip"], port=443, resolved_ips=[fx["ip"]])
    fs = findings.evaluate(r)
    ids = [f["id"] for f in fs]
    for expected in (
        "LZ-KEX-001",
        "LZ-KEX-006",
        "LZ-PROTO-001",
        "LZ-PROTO-002",
        "LZ-PROTO-003",
        "LZ-SYM-002",
        "LZ-CERT-004",
        "LZ-CERT-005",
        "LZ-AUTH-001",
    ):
        assert expected in ids
    sev = [findings.SEVERITY_ORDER[f["severity"]] for f in fs]
    assert sev == sorted(sev)
    for f in fs:
        assert re.fullmatch(r"LZ-[A-Z]+-\d{3}", f["id"])
        assert f["category"] in (
            "key_establishment",
            "protocol",
            "authentication",
            "symmetric",
            "certificate",
            "http",
        )
        assert f["references"] and all(ref["url"].startswith("https://") for ref in f["references"])
        assert f["evidence"] and all(isinstance(e["value"], str) for e in f["evidence"])


def test_hybrid_kex_is_not_reported_as_pq_authentication():
    fs = {f["id"]: f for f in findings.evaluate(analyze(full()))}
    assert "LZ-KEX-002" in fs and "LZ-AUTH-001" in fs  # hybrid KEX, yet authentication still classical
    assert "LZ-AUTH-002" not in fs


def test_never_claims_quantum_safe():
    for fx in _fixtures():
        r = P.analyze(fx["probes"], fx["http"], ip=fx["ip"], port=443, resolved_ips=[fx["ip"]])
        fs = findings.evaluate(r)
        blob = json.dumps(
            [r, fs, readiness.assess(r), migration.build_recommendations(r, fs, host=fx["host"], port=443)]
        ).lower()
        for m in re.finditer(r"quantum[- ]safe|quantum[- ]proof|quantum[- ]secure", blob):
            sentence = blob[max(0, m.start() - 120) : m.end()]
            assert "not" in sentence, sentence


# --- determinism & migration ---------------------------------------------------------------------------
def test_pipeline_is_deterministic():
    probes = full(hp_group="x25519", singles=("-", "alert", "alert"), x_single="alert")
    runs = []
    for _ in range(3):
        r = analyze(copy.deepcopy(probes))
        fs = findings.evaluate(r)
        runs.append(
            json.dumps(
                [r, fs, readiness.assess(r), migration.build_recommendations(r, fs, host=HOST, port=443)]
            )
        )
    assert runs[0] == runs[1] == runs[2]
    shuffled = list(reversed(copy.deepcopy(probes)))
    assert readiness.assess(analyze(shuffled))["score"] == readiness.assess(analyze(probes))["score"]
    assert [f["id"] for f in findings.evaluate(analyze(shuffled))] == [
        f["id"] for f in findings.evaluate(analyze(probes))
    ]


def test_migration_recommendations_trace_to_findings():
    fx = _fixtures()[1]
    r = P.analyze(fx["probes"], fx["http"], ip=fx["ip"], port=443, resolved_ips=[fx["ip"]])
    fs = findings.evaluate(r)
    recs = migration.build_recommendations(r, fs, host=fx["host"], port=443)
    fids = {f["id"] for f in fs}
    assert [x["recommendation"]["id"] for x in recs] == [f"LZ-REC-{i:03d}" for i in range(1, len(recs) + 1)]
    assert [x["stage"] for x in recs] == sorted(x["stage"] for x in recs)
    for x in recs:
        rec = x["recommendation"]
        assert rec["finding_id"] is None or rec["finding_id"] in fids
        assert rec["priority"] in ("critical", "high", "medium", "low")
        assert rec["complexity"] in ("low", "medium", "high")
        if rec["finding_id"] is None:  # observation-derived: must quote what was observed
            assert fx["host"] in rec["title"]
    # every actionable finding is addressed by at least one recommendation
    assert {f["id"] for f in fs if f["severity"] != "info"} <= {
        x["recommendation"]["finding_id"] for x in recs
    }
    plan = migration.roadmap("id", "https://x", recs)
    assert [s["key"] for s in plan["stages"]] == [
        "discovery",
        "prioritisation",
        "preparation",
        "pilot",
        "production",
        "validation",
    ]
    assert sum(len(s["recommendations"]) for s in plan["stages"]) == len(recs)
    kex = [x for x in recs if x["recommendation"]["finding_id"] == "LZ-KEX-001"]
    assert {x["stage"] for x in kex} == {2, 3, 4, 5}


def test_unloaded_ca_bundle_is_unknown_not_untrusted():
    r = analyze(full())
    for p in r["probes"]:
        if (p.get("observation") or {}).get("verification"):
            p["observation"]["verification"].update(trusted=None, message="CA bundle could not be loaded")
    if r["tls"].get("verification"):
        r["tls"]["verification"].update(trusted=None, message="CA bundle could not be loaded")
    assert readiness.ce_trusted(r)[0] == "unknown"
    assert "LZ-CERT-001" not in {f["id"] for f in findings.evaluate(r)}


def test_migration_commands_bracket_ipv6_and_skip_sni_for_addresses():
    r = analyze(full(hp_group="x25519", singles=("-", "alert", "alert"), x_single="alert"))
    fs = findings.evaluate(r)
    text = json.dumps(migration.build_recommendations(r, fs, host="2001:db8::5", port=8443))
    assert "-connect [2001:db8::5]:8443" in text and "-servername 2001" not in text
    assert "None" not in text
    named = json.dumps(migration.build_recommendations(r, fs, host=HOST, port=443))
    assert f"-connect {HOST}:443 -servername {HOST}" in named
