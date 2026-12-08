# Known-answer test vectors

Small subsets of the official NIST ACVP test vectors, used by `../test_kat.py`.

| File | Contents | Source (`gen-val/json-files/<dir>/internalProjection.json`) |
|---|---|---|
| `mlkem_fips203.json` | ML-KEM-512/768/1024: keyGen (d, z → ek, dk), encapsulation (ek, m → c, k), decapsulation (valid + modified ciphertext / implicit rejection), encapsulationKeyCheck and decapsulationKeyCheck failures | `ML-KEM-keyGen-FIPS203`, `ML-KEM-encapDecap-FIPS203` |
| `mldsa_fips204.json` | ML-DSA-44/65/87: keyGen (seed → pk, sk), sigVer (external / pure, valid and invalid), deterministic sigGen (external / pure) | `ML-DSA-keyGen-FIPS204`, `ML-DSA-sigVer-FIPS204`, `ML-DSA-sigGen-FIPS204` |
| `slhdsa_fips205.json` | SLH-DSA: keyGen for all 12 parameter sets; sigVer (external / pure) for SHA2-128f (valid + invalid), SHAKE-128f (valid), SHA2-128s (valid), SHAKE-128s (invalid) | `SLH-DSA-keyGen-FIPS205`, `SLH-DSA-sigVer-FIPS205` |

- **Repository:** https://github.com/usnistgov/ACVP-Server
- **Commit:** `c719d09ba78c58c8a2083f0967c23fafb2e088bc` (latest commit touching `gen-val/json-files` when retrieved, 2026-12-08)
- **Selection:** whole test cases copied with their original `tcId`, `parameterSet` and field values
  (hex strings unchanged); only the smallest cases per group were kept to stay under 500 KB in total.
  The JSON wrapper (`source`, grouping by operation) was added by LatticeZero.

## License / attribution

These vectors are NIST-developed material from the ACVP-Server project, provided by the National
Institute of Standards and Technology as a public service and not subject to copyright protection
within the United States. The project's notice permits use, copying and distribution provided the
notice is kept and NIST is acknowledged as the source; modified works should state what changed.

Acknowledgement: test vectors courtesy of the National Institute of Standards and Technology (NIST),
ACVP-Server. Change notice (2026-12-08): subset extracted and regrouped as described above; no
values were altered. NIST provides the material "AS IS" without warranty of any kind (see the full
notice in the upstream README).
