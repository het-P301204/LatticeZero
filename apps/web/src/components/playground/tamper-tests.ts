import { api as defaultApi, isApiError, type Api } from "@/lib/api/client";
import type { DecryptResponse, EncryptResponse, KemKeygenResponse, SignResponse, SignatureKeygenResponse, VerifyResponse } from "@/lib/api/types";
import { flipPackageByte } from "./real-kem";

type PostApi = Pick<Api, "post">;

export interface PackageTamperResult {
  algorithm: string;
  packageBytes: number;
  intactOk: boolean;
  intactMs: number;
  /** API error code for the tampered package, or `null` if it was (unexpectedly) accepted. */
  tamperedCode: string | null;
  tamperedAccepted: boolean;
  encryptMs: number;
}

/** Encrypt for real, flip one bit of the package, and ask the engine to decrypt both versions. */
export async function runPackageTamper(message: string, opts: { api?: PostApi; signal?: AbortSignal } = {}): Promise<PackageTamperResult> {
  const { api = defaultApi, signal } = opts;
  const kg = await api.post<KemKeygenResponse>("/kem/keygen", { algorithm: "ML-KEM-768" }, { signal });
  const enc = await api.post<EncryptResponse>("/encryption/encrypt", { public_key_pem: kg.public_key_pem, plaintext: message }, { signal });
  const ok = await api.post<DecryptResponse>("/encryption/decrypt", { private_key_pem: kg.private_key_pem, package: enc.package_b64 }, { signal });
  let tamperedCode: string | null = null;
  let tamperedAccepted = false;
  try {
    await api.post<DecryptResponse>("/encryption/decrypt", { private_key_pem: kg.private_key_pem, package: flipPackageByte(enc.package_b64) }, { signal });
    tamperedAccepted = true;
  } catch (e) {
    if (!isApiError(e) || e.status === 0 || e.status >= 500) throw e;
    tamperedCode = e.code;
  }
  return {
    algorithm: kg.algorithm,
    packageBytes: enc.sizes.package,
    intactOk: ok.authenticated === true && ok.plaintext === message,
    intactMs: ok.timing_ms.total,
    tamperedCode,
    tamperedAccepted,
    encryptMs: enc.timing_ms.total,
  };
}

export interface SignatureTamperResult {
  algorithm: string;
  signatureBytes: number;
  signMs: number;
  validOriginal: boolean;
  verifyMs: number;
  validAltered: boolean;
  alteredReason: string | null;
}

/** Sign for real with ML-DSA-65, then verify the original and a one-character change. */
export async function runSignatureTamper(message: string, opts: { api?: PostApi; signal?: AbortSignal } = {}): Promise<SignatureTamperResult> {
  const { api = defaultApi, signal } = opts;
  const kg = await api.post<SignatureKeygenResponse>("/signatures/keygen", { algorithm: "ML-DSA-65" }, { signal });
  const sig = await api.post<SignResponse>("/signatures/sign", { private_key_pem: kg.private_key_pem, message }, { signal });
  const good = await api.post<VerifyResponse>("/signatures/verify", { public_key_pem: kg.public_key_pem, message, signature_b64: sig.signature_b64 }, { signal });
  const altered = message.length ? message.slice(0, -1) + (message.endsWith(".") ? "!" : ".") : "x";
  const bad = await api.post<VerifyResponse>("/signatures/verify", { public_key_pem: kg.public_key_pem, message: altered, signature_b64: sig.signature_b64 }, { signal });
  return {
    algorithm: kg.algorithm,
    signatureBytes: sig.sizes.signature,
    signMs: sig.timing_ms.sign,
    validOriginal: good.valid,
    verifyMs: good.timing_ms.verify,
    validAltered: bad.valid,
    alteredReason: bad.reason,
  };
}
