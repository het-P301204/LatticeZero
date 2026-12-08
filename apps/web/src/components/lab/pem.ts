/** Client-side PEM inspection: detects key kind, algorithm (from the OID) and the raw-key fingerprint. Never sent anywhere. */

export interface PemInfo {
  kind: "public" | "private" | "unknown";
  algorithm: string | null;
  /** SHA-256 hex of the raw public key, matching the engine's `fingerprint`, when it can be derived. */
  fingerprint: string | null;
}

const NIST = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04];

interface Known {
  oid: number[];
  algorithm: string;
  /** Raw public key length in bytes (for fingerprints). */
  publicBytes?: number;
}

const SLH = [
  ["SHA2-128s", 32],
  ["SHA2-128f", 32],
  ["SHA2-192s", 48],
  ["SHA2-192f", 48],
  ["SHA2-256s", 64],
  ["SHA2-256f", 64],
  ["SHAKE-128s", 32],
  ["SHAKE-128f", 32],
  ["SHAKE-192s", 48],
  ["SHAKE-192f", 48],
  ["SHAKE-256s", 64],
  ["SHAKE-256f", 64],
] as const;

const KNOWN: Known[] = [
  { oid: [...NIST, 0x04, 0x01], algorithm: "ML-KEM-512", publicBytes: 800 },
  { oid: [...NIST, 0x04, 0x02], algorithm: "ML-KEM-768", publicBytes: 1184 },
  { oid: [...NIST, 0x04, 0x03], algorithm: "ML-KEM-1024", publicBytes: 1568 },
  { oid: [...NIST, 0x03, 0x11], algorithm: "ML-DSA-44", publicBytes: 1312 },
  { oid: [...NIST, 0x03, 0x12], algorithm: "ML-DSA-65", publicBytes: 1952 },
  { oid: [...NIST, 0x03, 0x13], algorithm: "ML-DSA-87", publicBytes: 2592 },
  ...SLH.map(([name, publicBytes], i) => ({
    oid: [...NIST, 0x03, 0x14 + i],
    algorithm: `SLH-DSA-${name}`,
    publicBytes,
  })),
  { oid: [0x2b, 0x65, 0x70], algorithm: "Ed25519", publicBytes: 32 },
  { oid: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], algorithm: "ECDSA-P256" },
  { oid: [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01], algorithm: "RSA-PSS-3072" },
];

function indexOfSeq(hay: Uint8Array, needle: number[]): number {
  outer: for (let i = 0; i <= hay.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return i;
  }
  return -1;
}

export async function inspectPem(pem: string): Promise<PemInfo> {
  const m = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(pem.trim());
  if (!m) return { kind: "unknown", algorithm: null, fingerprint: null };
  const kind = /PUBLIC KEY/.test(m[1]) ? "public" : /PRIVATE KEY/.test(m[1]) ? "private" : "unknown";
  let der: Uint8Array;
  try {
    const bin = atob(m[2].replace(/\s+/g, ""));
    der = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    return { kind, algorithm: null, fingerprint: null };
  }
  const found = [...KNOWN].sort((a, b) => b.oid.length - a.oid.length).find((k) => indexOfSeq(der, k.oid) >= 0);
  let fingerprint: string | null = null;
  if (kind === "public" && found?.publicBytes && der.length >= found.publicBytes && globalThis.crypto?.subtle) {
    const raw = der.slice(der.length - found.publicBytes);
    const digest = await globalThis.crypto.subtle.digest("SHA-256", raw as BufferSource);
    fingerprint = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  }
  return { kind, algorithm: found?.algorithm ?? null, fingerprint };
}
