import { api as defaultApi, type Api } from "@/lib/api/client";
import type {
  DecryptResponse,
  EncryptResponse,
  KemAlgorithm,
  KemDecapsulateResponse,
  KemEncapsulateResponse,
  KemKeygenResponse,
} from "@/lib/api/types";
import { base64ToHex } from "@/lib/format";

/** Non-secret values captured from a real run. Private keys and shared secrets are never kept. */
export interface RealRun {
  algorithm: KemAlgorithm;
  message: string;
  provider: string;
  keygen: { fingerprint: string; publicKeyHex: string; publicKeyBytes: number; privateKeyBytes: number; ms: number };
  encaps: { ciphertextHex: string; ciphertextBytes: number; secretFingerprint: string; ms: number };
  decaps: { secretFingerprint: string; ms: number };
  secretsMatch: boolean;
  encrypt: {
    kdf: string;
    aead: string;
    saltHex: string;
    nonceHex: string;
    ciphertextHex: string;
    tagHex: string;
    plaintextBytes: number;
    kemCiphertextBytes: number;
    headerBytes: number;
    packageBytes: number;
    overheadBytes: number;
    ms: EncryptResponse["timing_ms"];
  };
  decrypt: { authenticated: boolean; plaintextMatches: boolean; ms: DecryptResponse["timing_ms"] };
}

export type RealStage = "keygen" | "encapsulate" | "decapsulate" | "encrypt" | "decrypt";

/**
 * Runs the real chain: keygen, encapsulate, decapsulate, encrypt, decrypt. The private key lives only in
 * this function's scope. `reveal_secret` is never requested; secrets are compared by fingerprint.
 */
export async function runRealKem(
  message: string,
  opts: { api?: Pick<Api, "post">; signal?: AbortSignal; onStage?: (stage: RealStage) => void; algorithm?: KemAlgorithm } = {},
): Promise<RealRun> {
  const { api = defaultApi, signal, onStage, algorithm = "ML-KEM-768" } = opts;

  onStage?.("keygen");
  const kg = await api.post<KemKeygenResponse>("/kem/keygen", { algorithm }, { signal });
  onStage?.("encapsulate");
  const enc = await api.post<KemEncapsulateResponse>("/kem/encapsulate", { public_key_pem: kg.public_key_pem }, { signal });
  onStage?.("decapsulate");
  const dec = await api.post<KemDecapsulateResponse>(
    "/kem/decapsulate",
    { private_key_pem: kg.private_key_pem, ciphertext_b64: enc.ciphertext_b64 },
    { signal },
  );
  onStage?.("encrypt");
  const pkg = await api.post<EncryptResponse>("/encryption/encrypt", { public_key_pem: kg.public_key_pem, plaintext: message }, { signal });
  onStage?.("decrypt");
  const out = await api.post<DecryptResponse>("/encryption/decrypt", { private_key_pem: kg.private_key_pem, package: pkg.package_b64 }, { signal });

  return {
    algorithm: kg.algorithm,
    message,
    provider: kg.provider,
    keygen: {
      fingerprint: kg.fingerprint,
      publicKeyHex: base64ToHex(kg.public_key_b64),
      publicKeyBytes: kg.sizes.public_key,
      privateKeyBytes: kg.sizes.private_key,
      ms: kg.timing_ms.keygen,
    },
    encaps: {
      ciphertextHex: base64ToHex(enc.ciphertext_b64),
      ciphertextBytes: enc.sizes.ciphertext,
      secretFingerprint: enc.secret_fingerprint,
      ms: enc.timing_ms.encapsulate,
    },
    decaps: { secretFingerprint: dec.secret_fingerprint, ms: dec.timing_ms.decapsulate },
    secretsMatch: enc.secret_fingerprint === dec.secret_fingerprint,
    encrypt: {
      kdf: pkg.kdf,
      aead: pkg.aead,
      saltHex: base64ToHex(pkg.fields.salt_b64),
      nonceHex: base64ToHex(pkg.fields.nonce_b64),
      ciphertextHex: base64ToHex(pkg.fields.ciphertext_b64),
      tagHex: base64ToHex(pkg.fields.tag_b64),
      plaintextBytes: pkg.sizes.plaintext,
      kemCiphertextBytes: pkg.sizes.kem_ciphertext,
      headerBytes: pkg.sizes.header,
      packageBytes: pkg.sizes.package,
      overheadBytes: pkg.sizes.overhead,
      ms: pkg.timing_ms,
    },
    decrypt: { authenticated: out.authenticated === true, plaintextMatches: out.plaintext === message, ms: out.timing_ms },
  };
}

/** Flip one bit of a base64 package, `fromEnd` bytes before its end (inside the GCM tag by default). */
export function flipPackageByte(b64: string, fromEnd = 8): string {
  const bin = atob(b64.replace(/\s+/g, ""));
  const i = Math.max(0, bin.length - 1 - fromEnd);
  const flipped = bin.slice(0, i) + String.fromCharCode(bin.charCodeAt(i) ^ 0x01) + bin.slice(i + 1);
  return btoa(flipped);
}
