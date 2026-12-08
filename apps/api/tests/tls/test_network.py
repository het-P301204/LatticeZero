"""Live scans of public sites. Skipped unless LZ_TEST_NETWORK=1 (low-impact: ≤ 9 handshakes + 1 HEAD each)."""

import os

import pytest

from latticezero.scanner import findings, probe, readiness, ssrf

pytestmark = [
    pytest.mark.network,
    pytest.mark.skipif(os.environ.get("LZ_TEST_NETWORK") != "1", reason="set LZ_TEST_NETWORK=1"),
]


@pytest.mark.parametrize("target", ["cloudflare.com", "example.com"])
def test_live_scan(target):
    resolved = ssrf.resolve_and_validate(ssrf.parse_target(target))
    probes, http, notes = probe.run_probes(resolved)
    result = probe.analyze(
        probes, http, ip=resolved.ip, port=443, resolved_ips=resolved.resolved_ips, notes=notes
    )
    ready = readiness.assess(result)
    hp = probe.obs(probes, "hybrid-preferred")
    cert = result["tls"]["certificate"]
    print(
        f"\n{target} @ {resolved.ip}: pqc_status={result['pqc_status']} group={hp['group']} "
        f"tls={hp['tls_version']} cipher={hp['cipher_suite']} cert={cert['public_key_algorithm']} "
        f"{cert['curve'] or cert['public_key_bits']} sig={hp['peer_signature_algorithm']} "
        f"versions={result['tls']['versions']} hybrid_groups={result['tls']['hybrid_groups']} "
        f"score={ready['score']} coverage={ready['coverage']} band={ready['band']['id']} "
        f"findings={[f['id'] for f in findings.evaluate(result)]} probes={len(probes)}"
    )
    assert (
        hp["ok"]
        and result["tls"]["verification"]["trusted"]
        and result["tls"]["verification"]["hostname_match"]
    )
    assert result["pqc_status"] in probe.PQC_STATUSES
    assert len(probes) <= 9
