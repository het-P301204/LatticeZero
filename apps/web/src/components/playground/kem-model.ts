/** Static model of the nine-step ML-KEM walkthrough. Sizes are the FIPS 203 values for ML-KEM-768. */

export const KEM768 = { publicKey: 1184, privateKey: 2400, ciphertext: 1088, sharedSecret: 32 } as const;
/** Package overhead (header + tag) from the docs/API.md example. Illustration only. */
export const ILLUSTRATIVE_OVERHEAD = 1236;
export const DEFAULT_MESSAGE = "Meet at the lattice, 09:00.";

export type Actor = "alice" | "bob" | "channel" | "both";

export interface IoItem {
  label: string;
  /** Byte size shown as a badge, when meaningful. */
  bytes?: number;
  note?: string;
}

export interface KemStepDef {
  id: string;
  title: string;
  actor: Actor;
  /** One sentence for the progress tooltip and screen readers. */
  summary: string;
  what: string;
  inputs: IoItem[];
  outputs: IoItem[];
  reference: string;
  /** Text alternative for the diagram at this step. */
  alt: string;
  eve: string;
  caveat?: string;
}

export const KEM_STEPS: KemStepDef[] = [
  {
    id: "keygen",
    title: "Key generation",
    actor: "alice",
    summary: "Alice generates an ML-KEM key pair.",
    what: "Alice expands a random seed into a public matrix A and samples two small secret vectors, s and e. The public key is built from t = A·s + e; the private key holds s. Recovering s from (A, t) is the Module Learning With Errors problem, which is not known to be solvable by classical or quantum computers.",
    inputs: [{ label: "Fresh randomness (seeds d and z)", bytes: 64 }],
    outputs: [
      { label: "Encapsulation key ek (public)", bytes: KEM768.publicKey },
      { label: "Decapsulation key dk (private, stays with Alice)", bytes: KEM768.privateKey },
    ],
    reference: "FIPS 203 §7.1, Algorithm 19 (ML-KEM.KeyGen)",
    alt: "Alice's panel shows a grid of lattice coefficients settling into place, then a public key and a private key appear in her inventory.",
    eve: "Nothing has been sent yet.",
  },
  {
    id: "public-key",
    title: "Public key transfer",
    actor: "channel",
    summary: "Alice sends her public key to Bob over an open channel.",
    what: "Alice sends ek to Bob. The channel may be watched: the public key is meant to be public, and knowing it does not let anyone compute the shared secret. Only Alice's private key can do that.",
    inputs: [{ label: "Encapsulation key ek", bytes: KEM768.publicKey }],
    outputs: [{ label: "ek received by Bob", bytes: KEM768.publicKey }],
    reference: "FIPS 203 §7.1 (ek is public); key authenticity is a separate problem",
    alt: "A packet labelled ek travels from Alice to Bob along the channel. A watcher in the middle can see it.",
    eve: "Eve sees ek. That is fine: it is public by design.",
    caveat: "Nothing here proves the key really belongs to Alice. Authentication (certificates, signatures) is a separate track.",
  },
  {
    id: "encapsulate",
    title: "Encapsulation",
    actor: "bob",
    summary: "Bob derives a shared secret and a KEM ciphertext from Alice's public key.",
    what: "Bob draws a random 32-byte value m. Using ek, he encodes m as a noisy lattice ciphertext c, and derives the shared secret K from m and a hash of ek. Encapsulation is randomised: doing it twice gives different (K, c) pairs.",
    inputs: [
      { label: "Encapsulation key ek", bytes: KEM768.publicKey },
      { label: "Random message m", bytes: 32 },
    ],
    outputs: [
      { label: "Shared secret K (stays with Bob)", bytes: KEM768.sharedSecret },
      { label: "KEM ciphertext c", bytes: KEM768.ciphertext },
    ],
    reference: "FIPS 203 §7.2, Algorithm 20 (ML-KEM.Encaps)",
    alt: "Bob's panel shows a lattice grid settling, then a shared secret and a KEM ciphertext appear in his inventory.",
    eve: "Nothing is on the wire yet.",
  },
  {
    id: "ciphertext",
    title: "KEM ciphertext transfer",
    actor: "channel",
    summary: "Bob sends the KEM ciphertext back to Alice.",
    what: "Bob sends c to Alice. Without Alice's private key, c reveals nothing useful about K. The secret itself never travels.",
    inputs: [{ label: "KEM ciphertext c", bytes: KEM768.ciphertext }],
    outputs: [{ label: "c received by Alice", bytes: KEM768.ciphertext }],
    reference: "FIPS 203 §7.2 (ciphertext output)",
    alt: "A packet labelled c travels from Bob to Alice along the channel.",
    eve: "Eve sees c. Without dk it does not reveal K.",
    caveat: "In LatticeZero's message format the KEM ciphertext rides in the package header. The demo sends it separately here for clarity.",
  },
  {
    id: "decapsulate",
    title: "Decapsulation",
    actor: "alice",
    summary: "Alice recovers the shared secret with her private key.",
    what: "Alice uses dk to decode c back to m, re-encrypts m to check that c is well formed (the Fujisaki–Okamoto check), and derives K. If c was modified, the check fails and she gets an unrelated pseudo-random secret instead of an error: this is implicit rejection.",
    inputs: [
      { label: "Decapsulation key dk", bytes: KEM768.privateKey },
      { label: "KEM ciphertext c", bytes: KEM768.ciphertext },
    ],
    outputs: [{ label: "Shared secret K", bytes: KEM768.sharedSecret }],
    reference: "FIPS 203 §7.3, Algorithm 21 (ML-KEM.Decaps)",
    alt: "Alice's panel shows a lattice grid settling, then a shared secret appears in her inventory.",
    eve: "Nothing is on the wire.",
  },
  {
    id: "shared-secret",
    title: "Shared secret established",
    actor: "both",
    summary: "Alice and Bob now hold the same 32-byte secret.",
    what: "Both sides hold the same 32-byte K, and it never crossed the channel. The glyphs are a fingerprint of K: equal glyphs mean equal secrets, and the secret itself is never shown.",
    inputs: [
      { label: "Alice's K", bytes: KEM768.sharedSecret },
      { label: "Bob's K", bytes: KEM768.sharedSecret },
    ],
    outputs: [{ label: "Matching fingerprints" }],
    reference: "FIPS 203 §3 and Table 3 (256-bit shared secret key)",
    alt: "Alice's and Bob's fingerprint glyphs start different, then both settle into the same pattern and a check mark appears.",
    eve: "Eve has ek and c but not K.",
  },
  {
    id: "hkdf",
    title: "Symmetric key derivation (HKDF)",
    actor: "both",
    summary: "Both sides derive the same AES-256 key from the shared secret.",
    what: "ML-KEM is a key encapsulation mechanism, not a cipher. K is fed into HKDF-SHA-384 with a random salt to derive the AES-256-GCM key that actually encrypts data. Both sides run the same derivation and get the same key.",
    inputs: [
      { label: "Shared secret K", bytes: KEM768.sharedSecret },
      { label: "Random salt", bytes: 32 },
      { label: "Context label (info)" },
    ],
    outputs: [{ label: "AES-256 key", bytes: 32 }],
    reference: "RFC 5869 (HKDF); package layout in docs/FORMATS.md",
    alt: "The shared-secret glyph feeds into a row of eight bars that grow, representing the derived symmetric key, on both sides.",
    eve: "Eve has neither K nor the AES key.",
  },
  {
    id: "encrypt",
    title: "Encrypted message transfer",
    actor: "bob",
    summary: "Bob encrypts a message with AES-256-GCM and sends it.",
    what: "Bob encrypts the message with AES-256-GCM using a fresh 12-byte nonce. The package carries the header (KEM ciphertext, salt, nonce), the ciphertext, and a 16-byte authentication tag. The tag covers the ciphertext, so any change is detected.",
    inputs: [
      { label: "AES-256 key", bytes: 32 },
      { label: "Nonce", bytes: 12 },
      { label: "Plaintext message" },
    ],
    outputs: [{ label: "Package: header + ciphertext + tag" }],
    reference: "NIST SP 800-38D (GCM); docs/FORMATS.md",
    alt: "A message in Bob's panel turns into scrambled blocks, and a package packet travels from Bob to Alice.",
    eve: "Eve sees nonce, ciphertext and tag: unreadable, and any change is detectable.",
  },
  {
    id: "decrypt",
    title: "Decryption and authentication",
    actor: "alice",
    summary: "Alice verifies the tag, then decrypts.",
    what: "Alice recovers K from the header, derives the same AES key, and AES-GCM checks the tag before releasing any plaintext. A valid tag means the package is exactly what Bob sent and was encrypted by someone who knew the key.",
    inputs: [
      { label: "Package", note: "header + ciphertext + tag" },
      { label: "Decapsulation key dk", bytes: KEM768.privateKey },
    ],
    outputs: [{ label: "Plaintext message, tag verified" }],
    reference: "NIST SP 800-38D §7.2 (GCM-AD); FIPS 203 §7.3",
    alt: "Scrambled blocks in Alice's panel resolve into the readable message and a tag-verified check mark appears.",
    eve: "Nothing is on the wire.",
    caveat: "A valid tag shows the message is intact. It does not prove who Bob is: that needs a signature or a trusted channel.",
  },
];

export interface Chip {
  id: "ek" | "dk" | "K" | "aes" | "c" | "m";
  label: string;
  tone: "public" | "secret" | "shared" | "key" | "data";
  bytes?: number;
}

/** What each participant holds after step `step` (0-based) has played. */
export function inventoryAt(step: number): { alice: Chip[]; bob: Chip[] } {
  const alice: Chip[] = [];
  const bob: Chip[] = [];
  if (step >= 0) {
    alice.push({ id: "ek", label: "Public key ek", tone: "public", bytes: KEM768.publicKey });
    alice.push({ id: "dk", label: "Private key dk", tone: "secret", bytes: KEM768.privateKey });
  }
  if (step >= 1) bob.push({ id: "ek", label: "Public key ek", tone: "public", bytes: KEM768.publicKey });
  if (step >= 2) {
    bob.push({ id: "K", label: "Shared secret K", tone: "shared", bytes: KEM768.sharedSecret });
    bob.push({ id: "c", label: "KEM ciphertext c", tone: "public", bytes: KEM768.ciphertext });
  }
  if (step >= 4) alice.push({ id: "K", label: "Shared secret K", tone: "shared", bytes: KEM768.sharedSecret });
  if (step >= 6) {
    alice.push({ id: "aes", label: "AES-256 key", tone: "key", bytes: 32 });
    bob.push({ id: "aes", label: "AES-256 key", tone: "key", bytes: 32 });
    bob.push({ id: "m", label: "Message", tone: "data" });
  }
  if (step >= 8) alice.push({ id: "m", label: "Message (tag verified)", tone: "data" });
  return { alice, bob };
}

export interface PacketSpec {
  from: "alice" | "bob";
  label: string;
  bytes: number;
}

/** The packet that crosses the channel during `step`, if any. */
export function packetAt(step: number, packageBytes: number): PacketSpec | null {
  if (step === 1) return { from: "alice", label: "ek", bytes: KEM768.publicKey };
  if (step === 3) return { from: "bob", label: "c", bytes: KEM768.ciphertext };
  if (step === 7) return { from: "bob", label: "package", bytes: packageBytes };
  return null;
}

/** Packet width in diagram units: proportional to bytes (1 unit per 10 B). */
export function packetWidth(bytes: number): number {
  return Math.max(18, bytes / 10);
}
