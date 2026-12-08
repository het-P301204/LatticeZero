"""``.lzero`` format: layout, key schedule conformance, strict parsing and tamper detection."""

import hashlib
import json
import struct

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from latticezero.crypto import engine
from latticezero.crypto import package as P
from latticezero.crypto.engine import AuthenticationFailed, InvalidKeyError

LIMIT = 1 << 20
MSG = "Post-quantum hello — ünïcödé ✓".encode()


def seal_message(key, plaintext=MSG):
    return P.seal(key.public_key(), plaintext, P.message_metadata()).data


def offsets(data: bytes) -> dict:
    ct_len, meta_len = struct.unpack(">HH", data[12:16])
    (payload_len,) = struct.unpack(">Q", data[16:24])
    meta_off = 68 + ct_len
    pay_off = meta_off + meta_len
    return {
        "ct_len": ct_len,
        "meta_len": meta_len,
        "payload_len": payload_len,
        "meta_off": meta_off,
        "pay_off": pay_off,
    }


# ---------------------------------------------------------------------------- round trips & layout


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_message_roundtrip_and_layout(alg, kem_key):
    key = kem_key(alg)
    sealed = P.seal(key.public_key(), MSG, P.message_metadata())
    data = sealed.data
    o = offsets(data)
    assert data[:8] == b"\x89LZERO\r\n"
    assert data[8] == 1 and data[9] == P.KEM_IDS[alg] and data[10] == 0x01 and data[11] == 0x01
    assert o["ct_len"] == engine.SPECS[alg].ciphertext
    assert o["payload_len"] == len(MSG) + 16
    assert len(data) == o["pay_off"] + o["payload_len"]
    h = sealed.package.header
    assert h.salt == data[24:56] and h.nonce == data[56:68]
    assert h.kem_ciphertext == data[68 : 68 + o["ct_len"]]
    assert json.loads(data[o["meta_off"] : o["pay_off"]]) == {
        "type": "message",
        "created_at": h.metadata["created_at"],
    }
    assert h.raw == data[: o["pay_off"]] and h.header_size == o["pay_off"]
    assert set(sealed.timing_ms) == {"encapsulate", "kdf", "encrypt", "total"}
    assert all(v >= 0 for v in sealed.timing_ms.values())

    opened = P.open_package(key, data, LIMIT, expected_type="message")
    assert opened.plaintext == MSG
    assert opened.header.metadata == h.metadata
    assert set(opened.timing_ms) == {"decapsulate", "kdf", "decrypt", "total"}


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_file_roundtrip(alg, kem_key):
    key = kem_key(alg)
    blob = bytes(range(256)) * 300
    meta = P.file_metadata("../../reports/Q3 résumé.pdf", "Application/PDF; charset=binary", blob)
    assert meta["original_name"] == "Q3 résumé.pdf" and meta["content_type"] == "application/pdf"
    data = P.seal(key.public_key(), blob, meta).data
    opened = P.open_package(key, data, LIMIT, expected_type="file")
    assert opened.plaintext == blob
    assert opened.header.metadata["sha256"] == hashlib.sha256(blob).hexdigest()
    assert opened.header.metadata["original_size"] == len(blob)


def test_empty_plaintext_is_representable(kem_key):
    key = kem_key("ML-KEM-768")
    data = seal_message(key, b"")
    assert offsets(data)["payload_len"] == 16
    assert P.open_package(key, data, LIMIT).plaintext == b""


def test_every_package_uses_fresh_encapsulation_salt_and_nonce(kem_key):
    key = kem_key("ML-KEM-768")
    a, b = P.parse(seal_message(key), LIMIT).header, P.parse(seal_message(key), LIMIT).header
    assert a.salt != b.salt and a.nonce != b.nonce and a.kem_ciphertext != b.kem_ciphertext


def test_kdf_info_is_domain_separated():
    assert P.kdf_info("ML-KEM-768") == b"LatticeZero/v1/lzero/ML-KEM-768/AES-256-GCM/payload-key"
    assert len({P.kdf_info(k) for k in engine.KEM_ALGORITHMS}) == 3


@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_construction_matches_spec_independently(alg, kem_key):
    """Re-derive the payload key with pyca primitives directly from the documented construction."""
    key = kem_key(alg)
    data = seal_message(key)
    o = offsets(data)
    salt, nonce = data[24:56], data[56:68]
    ss = key.decapsulate(data[68 : 68 + o["ct_len"]])
    info = b"LatticeZero/v1/lzero/" + alg.encode() + b"/AES-256-GCM/payload-key"
    dem_key = HKDF(algorithm=hashes.SHA384(), length=32, salt=salt, info=info).derive(ss)
    assert AESGCM(dem_key).decrypt(nonce, data[o["pay_off"] :], data[: o["pay_off"]]) == MSG


# ---------------------------------------------------------------------------- tampering


def _flip(data: bytes, index: int, mask: int = 0x01) -> bytes:
    b = bytearray(data)
    b[index] ^= mask
    return bytes(b)


AUTH_REGIONS = {
    "salt": lambda o: 24 + 5,
    "nonce": lambda o: 56 + 3,
    "kem_ciphertext_first": lambda o: 68,
    "kem_ciphertext_last": lambda o: 68 + o["ct_len"] - 1,
    "aes_ciphertext": lambda o: o["pay_off"] + 2,
    "tag": lambda o: o["pay_off"] + o["payload_len"] - 1,
}


@pytest.mark.parametrize("region", list(AUTH_REGIONS))
@pytest.mark.parametrize("alg", engine.KEM_ALGORITHMS)
def test_tampering_authenticated_bytes_fails_generically(alg, region, kem_key):
    key = kem_key(alg)
    data = seal_message(key)
    bad = _flip(data, AUTH_REGIONS[region](offsets(data)))
    with pytest.raises(AuthenticationFailed) as exc:
        P.open_package(key, bad, LIMIT)
    assert str(exc.value) == P.GENERIC_AUTH_FAILURE


def test_tampering_metadata_keeping_it_valid_fails_authentication(kem_key):
    key = kem_key("ML-KEM-768")
    data = seal_message(key)
    o = offsets(data)
    meta = data[o["meta_off"] : o["pay_off"]]
    i = meta.index(b'"created_at":"') + len(b'"created_at":"')
    forged = meta[:i] + b"1" + meta[i + 1 :]  # 2026-... -> 1026-..., still canonical and valid
    P.decode_metadata(forged)
    bad = data[: o["meta_off"]] + forged + data[o["pay_off"] :]
    with pytest.raises(AuthenticationFailed):
        P.open_package(key, bad, LIMIT)


STRUCT_EDITS = {
    "magic": lambda d, o: _flip(d, 1),
    "version": lambda d, o: d[:8] + b"\x02" + d[9:],
    "kem_id_unknown": lambda d, o: d[:9] + b"\x09" + d[10:],
    "kem_id_other_kem": lambda d, o: d[:9] + bytes([1 if d[9] != 1 else 2]) + d[10:],
    "kdf_id": lambda d, o: d[:10] + b"\x02" + d[11:],
    "aead_id": lambda d, o: d[:11] + b"\x00" + d[12:],
    "ct_len": lambda d, o: d[:12] + struct.pack(">H", o["ct_len"] - 1) + d[14:],
    "meta_len_short": lambda d, o: d[:14] + struct.pack(">H", o["meta_len"] - 1) + d[16:],
    "meta_len_huge": lambda d, o: d[:14] + struct.pack(">H", 5000) + d[16:],
    "payload_len_short": lambda d, o: d[:16] + struct.pack(">Q", o["payload_len"] - 1) + d[24:],
    "payload_len_below_tag": lambda d, o: d[:16] + struct.pack(">Q", 15) + d[24:],
    "truncated_header": lambda d, o: d[:40],
    "truncated_in_kem_ct": lambda d, o: d[:100],
    "truncated_payload": lambda d, o: d[:-1],
    "trailing_byte": lambda d, o: d + b"\x00",
    "trailing_package": lambda d, o: d + d,
    "metadata_not_json": lambda d, o: d[: o["meta_off"]] + b"{" * o["meta_len"] + d[o["pay_off"] :],
    "empty": lambda d, o: b"",
}


@pytest.mark.parametrize("edit", list(STRUCT_EDITS))
def test_structural_corruption_is_malformed(edit, kem_key):
    key = kem_key("ML-KEM-768")
    data = seal_message(key)
    bad = STRUCT_EDITS[edit](data, offsets(data))
    with pytest.raises(P.MalformedPackage):
        P.parse(bad, LIMIT)
    with pytest.raises(P.MalformedPackage):
        P.open_package(key, bad, LIMIT)


def test_payload_limit(kem_key):
    key = kem_key("ML-KEM-768")
    data = seal_message(key, b"x" * 100)
    assert P.parse(data, 100).header.plaintext_size == 100
    with pytest.raises(P.PackageTooLarge):
        P.parse(data, 99)


def test_wrong_private_key_same_algorithm_fails_generically(kem_key):
    data = seal_message(kem_key("ML-KEM-768", 0))
    with pytest.raises(AuthenticationFailed) as exc:
        P.open_package(kem_key("ML-KEM-768", 1), data, LIMIT)
    assert str(exc.value) == P.GENERIC_AUTH_FAILURE


def test_wrong_algorithm_private_key_is_invalid_key(kem_key):
    data = seal_message(kem_key("ML-KEM-768"))
    with pytest.raises(InvalidKeyError):
        P.open_package(kem_key("ML-KEM-1024"), data, LIMIT)


def test_expected_type_is_enforced(kem_key):
    key = kem_key("ML-KEM-512")
    with pytest.raises(P.MalformedPackage, match="use message decryption"):
        P.open_package(key, seal_message(key), LIMIT, expected_type="file")


def _manual_package(key, meta_raw: bytes, plaintext: bytes) -> bytes:
    """Build a well-formed, correctly authenticated package with arbitrary metadata bytes."""
    pub = key.public_key()
    ct, ss = pub.encapsulate()
    salt, nonce = b"\x11" * 32, b"\x22" * 12
    header = P.build_header(pub.algorithm, salt, nonce, ct, meta_raw, len(plaintext) + 16)
    dem = engine.hkdf_sha384(ss, salt, P.kdf_info(pub.algorithm), 32)
    return header + engine.aead_encrypt("AES-256-GCM", dem, nonce, plaintext, header)


def test_file_integrity_mismatch_after_decryption_fails(kem_key):
    key = kem_key("ML-KEM-768")
    blob = b"genuine content"
    meta = P.file_metadata("a.txt", "text/plain", blob)
    meta["sha256"] = hashlib.sha256(b"something else").hexdigest()
    data = _manual_package(key, P.canonical_json(meta), blob)
    assert P.parse(data, LIMIT).header.metadata["sha256"] == meta["sha256"]
    with pytest.raises(AuthenticationFailed):
        P.open_package(key, data, LIMIT)
    meta["sha256"] = hashlib.sha256(blob).hexdigest()
    assert P.open_package(key, _manual_package(key, P.canonical_json(meta), blob), LIMIT).plaintext == blob


BAD_METADATA = {
    "non_canonical_spaces": b'{"created_at": "2026-12-08T00:00:00Z", "type": "message"}',
    "non_canonical_order": b'{"type":"message","created_at":"2026-12-08T00:00:00Z"}',
    "duplicate_key": b'{"created_at":"2026-12-08T00:00:00Z","type":"message","type":"message"}',
    "unknown_field": b'{"created_at":"2026-12-08T00:00:00Z","extra":1,"type":"message"}',
    "missing_field": b'{"type":"message"}',
    "unknown_type": b'{"created_at":"2026-12-08T00:00:00Z","type":"exe"}',
    "bad_timestamp": b'{"created_at":"yesterday","type":"message"}',
    "array": b'["message"]',
    "not_utf8": b'{"created_at":"\xff","type":"message"}',
    "nan": b'{"created_at":NaN,"type":"message"}',
    "file_bool_size": (
        b'{"content_type":"text/plain","created_at":"2026-12-08T00:00:00Z","original_name":"a",'
        b'"original_size":true,"sha256":"' + b"0" * 64 + b'","type":"file"}'
    ),
    "file_path_name": (
        b'{"content_type":"text/plain","created_at":"2026-12-08T00:00:00Z",'
        b'"original_name":"../a","original_size":0,"sha256":"' + b"0" * 64 + b'","type":"file"}'
    ),
    "file_upper_hex": (
        b'{"content_type":"text/plain","created_at":"2026-12-08T00:00:00Z","original_name":"a",'
        b'"original_size":0,"sha256":"' + b"A" * 64 + b'","type":"file"}'
    ),
    "too_large": b'{"created_at":"2026-12-08T00:00:00Z","type":"message","x":"' + b"a" * 4100 + b'"}',
}


@pytest.mark.parametrize("case", list(BAD_METADATA))
def test_bad_metadata_rejected(case, kem_key):
    raw = BAD_METADATA[case]
    with pytest.raises(P.MalformedPackage):
        P.decode_metadata(raw)
    if len(raw) <= P.MAX_METADATA_BYTES:
        data = _manual_package(kem_key("ML-KEM-768"), raw, b"")
        with pytest.raises(P.MalformedPackage):
            P.parse(data, LIMIT)


def test_file_size_must_match_payload(kem_key):
    meta = P.file_metadata("a.bin", None, b"abc")
    meta["original_size"] = 4
    data = _manual_package(kem_key("ML-KEM-768"), P.canonical_json(meta), b"abc")
    with pytest.raises(P.MalformedPackage, match="does not match the payload"):
        P.parse(data, LIMIT)


# ---------------------------------------------------------------------------- armor


def test_armor_roundtrip_and_line_length(kem_key):
    data = seal_message(kem_key("ML-KEM-1024"))
    text = P.armor(data)
    lines = text.split("\n")
    assert (
        lines[0] == "-----BEGIN LATTICEZERO MESSAGE-----" and lines[-1] == "-----END LATTICEZERO MESSAGE-----"
    )
    assert all(len(ln) == 64 for ln in lines[1:-2]) and 0 < len(lines[-2]) <= 64
    assert P.dearmor(text) == data
    assert P.dearmor("\r\n  " + text.replace("\n", "\r\n") + "\n\n") == data
    import base64

    b64 = base64.b64encode(data).decode()
    assert P.dearmor(b64) == data
    assert P.dearmor("\n".join(b64[i : i + 76] for i in range(0, len(b64), 76))) == data


@pytest.mark.parametrize(
    "text",
    [
        "-----BEGIN LATTICEZERO MESSAGE-----\nAAAA\n",
        "-----BEGIN PGP MESSAGE-----\nAAAA\n-----END PGP MESSAGE-----",
        "-----BEGIN LATTICEZERO MESSAGE-----\nnot*base64\n-----END LATTICEZERO MESSAGE-----",
        "AAA",
        "   ",
        "-----BEGIN LATTICEZERO MESSAGE-----\n-----END LATTICEZERO MESSAGE-----",
    ],
)
def test_bad_armor(text):
    with pytest.raises(P.MalformedPackage):
        P.dearmor(text)


# ---------------------------------------------------------------------------- file names


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("report.pdf", "report.pdf"),
        ("../../etc/passwd", "passwd"),
        ("..\\..\\Windows\\win.ini", "win.ini"),
        ("C:\\Users\\me\\secret.docx", "secret.docx"),
        (".bashrc", "bashrc"),
        ("...", "file"),
        ("", "file"),
        (None, "file"),
        ("a\x00b\nc\td.txt", "abcd.txt"),
        ("invoice\u202egpj.exe", "invoicegpj.exe"),
        ('a<b>c:"d|e?f*.txt', "abcdef.txt"),
        ("CON", "_CON"),
        ("nul.txt", "_nul.txt"),
        ("trailing. . ", "trailing"),
        ("Résumé – final.pdf", "Résumé – final.pdf"),
    ],
)
def test_sanitize_filename(raw, expected):
    assert P.sanitize_filename(raw) == expected


def test_sanitize_filename_truncates_keeping_extension():
    name = P.sanitize_filename("x" * 500 + ".tar.gz")
    assert len(name) <= 200 and name.endswith(".gz")


def test_content_disposition_is_rfc6266_safe():
    from latticezero.routers.files import content_disposition

    cd = content_disposition('../évil "name"\r\n.txt')
    assert cd == ("attachment; filename=\"evil name.txt\"; filename*=UTF-8''%C3%A9vil%20name.txt")
    assert "\r" not in cd and "\n" not in cd and "/" not in cd
