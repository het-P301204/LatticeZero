import base64
import csv
import io
import json
import uuid

import pytest

from latticezero.reports import pdf, sources
from latticezero.reports.export import safe_cell, to_csv

from .helpers import (
    PEM_PRIVATE,
    count_pdf_pages,
    sample_benchmark,
    sample_roadmap,
    sample_scan,
    seed_scan,
)

P = "/api/v1"
MARKERS = (b"PRIVATE KEY", b"FAKEKEYMATERIAL", b"BEGIN PRIVATE")


@pytest.fixture(autouse=True)
def _app(client):
    return client


@pytest.fixture
def bridged(monkeypatch):
    monkeypatch.setattr(sources, "scan_dict", lambda db, scan: sample_scan(scan.id))
    monkeypatch.setattr(sources, "roadmap", lambda db, scan: sample_roadmap(scan.id))
    monkeypatch.setattr(
        sources, "assessment", lambda db, scan: {"schema": "latticezero.assessment/v1", "scan_id": scan.id}
    )


# ---- PDF builders --------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", list(pdf.SCAN_KINDS))
def test_scan_report_kinds_render_valid_pdf(kind):
    data = pdf.build_scan_report(
        kind, sample_scan("s1", with_secret=True), sample_roadmap("s1"), compress=False
    )
    assert data.startswith(b"%PDF") and data.rstrip().endswith(b"%%EOF")
    assert count_pdf_pages(data) > 1
    assert b"Page 2 of" in data or b"of " in data
    for marker in MARKERS:
        assert marker not in data
    assert b"Post-quantum security, measured" in data and b"Lattice" in data


def test_consolidated_has_all_sections():
    data = pdf.build_scan_report("consolidated", sample_scan("s1"), sample_roadmap("s1"), compress=False)
    for text in (
        b"Executive summary",
        b"Scope and methodology",
        b"Readiness score and coverage",
        b"Findings",
        b"Supporting evidence",
        b"Risk and business",
        b"Remediation",
        b"Migration roadmap",
        b"Relevant standards",
        b"Assumptions and limitations",
        b"Stage 6",
    ):
        assert text in data, text
    assert (
        count_pdf_pages(pdf.build_scan_report("consolidated", sample_scan("s1"), sample_roadmap("s1"))) >= 4
    )


def test_report_handles_empty_scan_data():
    scan = sample_scan("s2")
    scan.update(findings=[], readiness=None, probes=[], tls={}, http={}, limitations=[])
    data = pdf.build_scan_report("consolidated", scan, None)
    assert data.startswith(b"%PDF") and count_pdf_pages(data) > 1


def test_long_findings_table_splits_across_pages():
    scan = sample_scan("s3")
    base = scan["findings"][0]
    scan["findings"] = [{**base, "id": f"LZ-X-{i:03d}", "description": "word " * 80} for i in range(80)]
    data = pdf.build_scan_report("consolidated", scan, sample_roadmap("s3"))
    assert count_pdf_pages(data) > 8


def test_benchmark_report():
    data = pdf.build_benchmark_report(sample_benchmark(), compress=False)
    assert data.startswith(b"%PDF") and count_pdf_pages(data) >= 2
    assert b"Benchmark Report" in data and b"FIPS 203 Table 3" in data
    assert not any(m in data for m in MARKERS)


def test_signature_verification_report():
    body = {
        "valid": True,
        "signature_algorithm": "ML-DSA-65",
        "algorithm": "ML-DSA-65",
        "file_name": "a.bin",
        "message_sha256": "ab" * 32,
        "public_key_fingerprint": "cd" * 32,
        "reason": None,
        "timing_ms": {"verify": 0.07},
    }
    data = pdf.build_signature_report(body, compress=False)
    assert data.startswith(b"%PDF") and b"Signature Verification Report" in data
    bad = pdf.build_signature_report({**body, "valid": False, "reason": PEM_PRIVATE}, compress=False)
    assert b"PRIVATE KEY" not in bad


def test_esc_redacts_private_keys():
    assert "PRIVATE" not in pdf.esc(f"x {PEM_PRIVATE} y")
    assert pdf.esc("<b>&") == "&lt;b&gt;&amp;"


# ---- export helpers ------------------------------------------------------------------------------


def test_csv_formula_injection_neutralised():
    assert safe_cell("=1+1") == "'=1+1" and safe_cell(5) == 5 and safe_cell("ok") == "ok"
    out = to_csv(["a", "b"], [{"a": "=cmd", "b": None}]).decode()
    assert out.splitlines()[1] == "'=cmd,"


# ---- HTTP ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("kind", ["readiness", "tls", "migration", "consolidated"])
def test_report_endpoints_pdf_json_csv(client, db, bridged, kind):
    scan = seed_scan(db, host=f"{kind}.example")
    pdf_r = client.get(f"{P}/reports/{kind}/{scan.id}?format=pdf")
    assert pdf_r.status_code == 200 and pdf_r.headers["content-type"] == "application/pdf"
    assert pdf_r.content.startswith(b"%PDF") and ".pdf" in pdf_r.headers["content-disposition"]
    assert client.get(f"{P}/reports/{kind}/{scan.id}?format=json").status_code == 200
    c = client.get(f"{P}/reports/{kind}/{scan.id}?format=csv")
    assert c.status_code == 200 and len(list(csv.reader(io.StringIO(c.text)))) >= 2
    assert json.loads(client.get(f"{P}/reports/{kind}/{scan.id}?format=json").content) is not None


def test_report_errors_and_log(client, db, bridged):
    ghost = str(uuid.uuid4())
    assert client.get(f"{P}/reports/consolidated/{ghost}").status_code == 404
    assert client.get(f"{P}/reports/bogus/{ghost}").status_code == 404
    assert client.get(f"{P}/reports/benchmark/{ghost}").status_code == 404
    pending = seed_scan(db, status="running", host="run.example")
    assert client.get(f"{P}/reports/readiness/{pending.id}").status_code == 409
    done = seed_scan(db, host="log.example")
    assert client.get(f"{P}/reports/readiness/{done.id}?format=docx").status_code == 422
    client.get(f"{P}/reports/readiness/{done.id}")
    items = client.get(f"{P}/reports").json()["items"]
    assert (
        items[0]["kind"] == "readiness" and items[0]["subject_id"] == done.id and items[0]["format"] == "pdf"
    )
    assert set(items[0]) == {"id", "kind", "subject_id", "format", "created_at", "title"}


def test_benchmark_report_endpoint(client, db):
    from latticezero.models import BenchmarkMeasurement, BenchmarkRun

    run = BenchmarkRun(
        category="kem",
        algorithms=["ML-KEM-768"],
        status="completed",
        config={"iterations": 3},
        result={"sizes": [], "reference_sizes": [], "notes": ["n"]},
    )
    db.add(run)
    db.flush()
    db.add(
        BenchmarkMeasurement(
            run_id=run.id,
            algorithm="ML-KEM-768",
            provider="pyca",
            operation="keygen",
            stats={"n": 1, "min": 1, "max": 1, "mean": 1, "median": 1, "stdev": 0, "p95": 1},
            samples=[1.0],
        )
    )
    db.commit()
    for fmt, magic in (("pdf", b"%PDF"), ("csv", b"run_id"), ("json", b"{")):
        r = client.get(f"{P}/reports/benchmark/{run.id}?format={fmt}")
        assert r.status_code == 200 and r.content.lstrip(b"\xef\xbb\xbf").startswith(magic)
    running = BenchmarkRun(category="kem", algorithms=[], status="running", config={}, result={})
    db.add(running)
    db.commit()
    assert client.get(f"{P}/reports/benchmark/{running.id}").status_code == 409


def _attested_verification(client, message="hello", tamper=False):
    keys = client.post(f"{P}/signatures/keygen", json={"algorithm": "ML-DSA-44"}).json()
    sig = client.post(f"{P}/signatures/sign",
                      json={"private_key_pem": keys["private_key_pem"], "message": message}).json()
    r = client.post(f"{P}/signatures/verify", json={
        "public_key_pem": keys["public_key_pem"],
        "message": message + ("!" if tamper else ""),
        "signature_b64": sig["signature_b64"],
    })
    assert r.status_code == 200, r.text
    return r.json()


def test_signature_verification_endpoint(client):
    for tamper in (False, True):
        v = _attested_verification(client, tamper=tamper)
        assert v["valid"] is (not tamper) and v["attestation"].count(".") == 1
        r = client.post(f"{P}/reports/signature-verification",
                        json={"attestation": v["attestation"], "file_name": "x\u0000.bin"})
        assert r.status_code == 200 and r.content.startswith(b"%PDF")


def test_signature_verification_report_cannot_be_forged(client):
    # The old request shape (a bare "valid": true) is no longer accepted.
    forged = {"valid": True, "signature_algorithm": "ML-DSA-65", "public_key_fingerprint": "ab" * 32,
              "message_sha256": "cd" * 32, "file_name": "contract.pdf"}
    r = client.post(f"{P}/reports/signature-verification", json=forged)
    assert r.status_code == 422
    # Editing the signed payload (invalid -> valid) breaks the MAC.
    token = _attested_verification(client, tamper=True)["attestation"]
    body_b64, mac_b64 = token.split(".")
    facts = json.loads(base64.urlsafe_b64decode(body_b64 + "=" * (-len(body_b64) % 4)))
    assert facts["valid"] is False
    facts["valid"] = True
    edited = base64.urlsafe_b64encode(json.dumps(facts, sort_keys=True, separators=(",", ":")).encode())
    for bad in (f"{edited.decode().rstrip('=')}.{mac_b64}", "garbage", "a.b", token + "x"):
        r = client.post(f"{P}/reports/signature-verification", json={"attestation": bad})
        assert r.status_code == 400 and r.json()["error"]["code"] == "invalid_attestation", bad


def test_signature_attestation_expires(client, monkeypatch):
    from types import SimpleNamespace

    from latticezero import attest

    old = attest.issue("signature-verification", {"valid": True})
    monkeypatch.setattr(attest, "time", SimpleNamespace(time=lambda: 10**10))
    r = client.post(f"{P}/reports/signature-verification", json={"attestation": old})
    assert r.status_code == 400 and r.json()["error"]["code"] == "attestation_expired"
    # A token for one purpose is not accepted for another.
    with pytest.raises(attest.ApiError):
        attest.verify("other-kind", attest.issue("signature-verification", {"valid": True}))



def test_oversized_values_do_not_break_reports():
    """A scanned site controls its certificate subject; a huge one must not abort the PDF."""

    def inflate(node):
        if isinstance(node, dict):
            huge = "CN=" + "x" * 8000
            return {k: (huge if k in ("subject", "issuer") else inflate(v)) for k, v in node.items()}
        if isinstance(node, list):
            return [inflate(v) for v in node]
        return node

    scan = inflate(sample_scan("s1"))
    for kind in ("tls", "consolidated"):
        data = pdf.build_scan_report(kind, scan, sample_roadmap("s1"), compress=False)
        assert data.startswith(b"%PDF") and b"more characters omitted" in data
