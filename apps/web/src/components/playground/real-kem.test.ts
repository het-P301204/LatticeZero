import { describe, expect, it, vi } from "vitest";
import { ApiError, type Api } from "@/lib/api/client";
import { flipPackageByte, runRealKem } from "./real-kem";
import { runPackageTamper, runSignatureTamper } from "./tamper-tests";

const b64 = (s: string) => btoa(s);
const FP = "ab".repeat(8);

/** Fake engine that answers like docs/API.md. */
function fakeApi(overrides: Record<string, unknown> = {}) {
  const post = vi.fn(async (path: string, body?: unknown) => {
    if (path in overrides) {
      const v = overrides[path];
      if (v instanceof Error) throw v;
      return v;
    }
    switch (path) {
      case "/kem/keygen":
        return {
          algorithm: "ML-KEM-768",
          provider: "pyca",
          public_key_pem: "PUBLIC-PEM",
          private_key_pem: "PRIVATE-PEM-DO-NOT-SHOW",
          public_key_b64: b64("public-key-bytes"),
          fingerprint: "cd".repeat(32),
          sizes: { public_key: 1184, private_key: 2400, ciphertext: 1088, shared_secret: 32 },
          timing_ms: { keygen: 0.12 },
        };
      case "/kem/encapsulate":
        return { algorithm: "ML-KEM-768", ciphertext_b64: b64("kem-ct"), secret_fingerprint: FP, sizes: { ciphertext: 1088, shared_secret: 32 }, timing_ms: { encapsulate: 0.1 } };
      case "/kem/decapsulate":
        return { algorithm: "ML-KEM-768", secret_fingerprint: FP, timing_ms: { decapsulate: 0.11 } };
      case "/encryption/encrypt":
        return {
          algorithm: "ML-KEM-768",
          kdf: "HKDF-SHA-384",
          aead: "AES-256-GCM",
          package_b64: b64("0123456789abcdefghijklmnopqrstuvwxyz"),
          armored: "",
          fields: { version: 1, kem_ciphertext_b64: b64("c"), salt_b64: b64("salt"), nonce_b64: b64("nonce"), metadata: { type: "message", created_at: "" }, ciphertext_b64: b64("ct"), tag_b64: b64("tag") },
          sizes: { plaintext: (body as { plaintext: string }).plaintext.length, kem_ciphertext: 1088, header: 1220, package: 1248, overhead: 1236 },
          timing_ms: { encapsulate: 0.1, kdf: 0.01, encrypt: 0.02, total: 0.2 },
        };
      case "/encryption/decrypt":
        return { plaintext: "hello", algorithm: "ML-KEM-768", metadata: {}, authenticated: true, timing_ms: { decapsulate: 0.1, kdf: 0.01, decrypt: 0.02, total: 0.2 } };
      default:
        throw new Error(`unexpected ${path}`);
    }
  });
  return Object.assign({ post } as unknown as Pick<Api, "post">, { calls: post.mock.calls });
}

describe("runRealKem", () => {
  it("calls the five real endpoints in order", async () => {
    const api = fakeApi();
    await runRealKem("hello", { api });
    expect(api.calls.map((c) => c[0])).toEqual(["/kem/keygen", "/kem/encapsulate", "/kem/decapsulate", "/encryption/encrypt", "/encryption/decrypt"]);
  });

  it("never asks for a revealed secret", async () => {
    const api = fakeApi();
    await runRealKem("hello", { api });
    for (const call of api.calls) expect(JSON.stringify(call[1])).not.toContain("reveal_secret");
  });

  it("binds public values, sizes and timings, and keeps no secrets", async () => {
    const run = await runRealKem("hello", { api: fakeApi() });
    expect(run.keygen.publicKeyBytes).toBe(1184);
    expect(run.keygen.publicKeyHex).toBe(Array.from("public-key-bytes", (c) => c.charCodeAt(0).toString(16)).join(""));
    expect(run.encaps.secretFingerprint).toBe(FP);
    expect(run.secretsMatch).toBe(true);
    expect(run.encrypt.packageBytes).toBe(1248);
    expect(run.encrypt.nonceHex).toBe(Array.from("nonce", (c) => c.charCodeAt(0).toString(16)).join(""));
    expect(run.decrypt).toMatchObject({ authenticated: true, plaintextMatches: true });
    expect(JSON.stringify(run)).not.toContain("PRIVATE-PEM");
  });

  it("reports mismatching fingerprints honestly", async () => {
    const run = await runRealKem("hello", { api: fakeApi({ "/kem/decapsulate": { algorithm: "ML-KEM-768", secret_fingerprint: "00".repeat(8), timing_ms: { decapsulate: 1 } } }) });
    expect(run.secretsMatch).toBe(false);
  });

  it("flags a plaintext mismatch", async () => {
    expect((await runRealKem("other", { api: fakeApi() })).decrypt.plaintextMatches).toBe(false);
  });

  it("propagates API errors", async () => {
    const err = new ApiError(0, "network_error", "offline");
    await expect(runRealKem("x", { api: fakeApi({ "/kem/keygen": err }) })).rejects.toBe(err);
  });
});

describe("flipPackageByte", () => {
  it("changes exactly one bit", () => {
    const original = b64("0123456789abcdefghij");
    const flipped = flipPackageByte(original, 4);
    const a = atob(original);
    const b = atob(flipped);
    let diff = 0;
    for (let i = 0; i < a.length; i++) if (a.charCodeAt(i) !== b.charCodeAt(i)) diff += (a.charCodeAt(i) ^ b.charCodeAt(i)).toString(2).replace(/0/g, "").length;
    expect(diff).toBe(1);
  });
});

describe("tamper tests", () => {
  it("reports a rejected tampered package", async () => {
    const reject = new ApiError(400, "authentication_failed", "Authentication failed.");
    let decryptCalls = 0;
    const base = fakeApi();
    const api = {
      post: vi.fn(async (path: string, body?: unknown) => {
        if (path === "/encryption/decrypt" && ++decryptCalls === 2) throw reject;
        return base.post(path, body);
      }),
    };
    const r = await runPackageTamper("hello", { api: api as never });
    expect(r).toMatchObject({ intactOk: true, tamperedAccepted: false, tamperedCode: "authentication_failed" });
  });

  it("does not hide a network failure as a rejection", async () => {
    const api = {
      post: vi.fn(async (path: string) => {
        if (path === "/kem/keygen") return { algorithm: "ML-KEM-768", public_key_pem: "p", private_key_pem: "s" };
        if (path === "/encryption/encrypt") return { package_b64: b64("abcdefghijklmnop"), sizes: { package: 1 }, timing_ms: { total: 1 } };
        if (path === "/encryption/decrypt" && api.post.mock.calls.filter((c) => c[0] === path).length === 1) return { authenticated: true, plaintext: "hello", timing_ms: { total: 1 } };
        throw new ApiError(0, "network_error", "offline");
      }),
    };
    await expect(runPackageTamper("hello", { api: api as never })).rejects.toBeInstanceOf(ApiError);
  });

  it("verifies the original and rejects the altered message", async () => {
    const api = {
      post: vi.fn(async (path: string, body?: { message?: string }) => {
        if (path === "/signatures/keygen") return { algorithm: "ML-DSA-65", public_key_pem: "p", private_key_pem: "s" };
        if (path === "/signatures/sign") return { signature_b64: "AAAA", sizes: { signature: 3309 }, timing_ms: { sign: 1 } };
        if (path === "/signatures/verify") {
          const ok = body?.message === "Pay 100 EUR to Alice.";
          return { valid: ok, reason: ok ? null : "signature mismatch", timing_ms: { verify: 0.5 } };
        }
        throw new Error(path);
      }),
    };
    const r = await runSignatureTamper("Pay 100 EUR to Alice.", { api: api as never });
    expect(r).toMatchObject({ validOriginal: true, validAltered: false, alteredReason: "signature mismatch", signatureBytes: 3309 });
  });
});
