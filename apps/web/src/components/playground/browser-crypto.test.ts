// @vitest-environment node
import { describe, expect, it } from "vitest";
import { applyFlips, decryptDemo, encryptDemo, flipKey, sha256Hex } from "./browser-crypto";

describe("WebCrypto teaching helpers", () => {
  it("hashes with real SHA-256", async () => {
    expect(await sha256Hex("abc")).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  it("encrypts, decrypts and sizes the parts (12-byte nonce, 16-byte tag)", async () => {
    const box = await encryptDemo("Transfer 100 EUR to Alice");
    expect(box.nonce).toHaveLength(12);
    expect(box.tag).toHaveLength(16);
    expect(box.ciphertext).toHaveLength(25);
    expect(await decryptDemo(box, {})).toEqual({ ok: true, plaintext: "Transfer 100 EUR to Alice" });
  });

  it.each(["nonce", "ciphertext", "tag"] as const)("rejects a single flipped bit in the %s", async (target) => {
    const box = await encryptDemo("hello world");
    expect(await decryptDemo(box, { [flipKey(target, 0)]: true })).toEqual({ ok: false });
  });

  it("flipping the same bit twice (restoring) works again", () => {
    const bytes = new Uint8Array([0, 1, 2]);
    expect(Array.from(applyFlips(bytes, "tag", { [flipKey("tag", 1)]: true }))).toEqual([0, 0, 2]);
    expect(Array.from(applyFlips(bytes, "tag", {}))).toEqual([0, 1, 2]);
  });

  it("uses a fresh nonce each time", async () => {
    const a = await encryptDemo("x");
    const b = await encryptDemo("x");
    expect(Array.from(a.nonce)).not.toEqual(Array.from(b.nonce));
  });
});
