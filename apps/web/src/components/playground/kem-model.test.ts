import { describe, expect, it } from "vitest";
import { ILLUSTRATIVE_OVERHEAD, KEM768, KEM_STEPS, inventoryAt, packetAt, packetWidth } from "./kem-model";

describe("KEM walkthrough model", () => {
  it("has the nine steps in order, each with a standard reference", () => {
    expect(KEM_STEPS.map((s) => s.id)).toEqual(["keygen", "public-key", "encapsulate", "ciphertext", "decapsulate", "shared-secret", "hkdf", "encrypt", "decrypt"]);
    for (const s of KEM_STEPS) {
      expect(s.reference).toMatch(/FIPS|RFC|NIST/);
      expect(s.alt.length).toBeGreaterThan(20);
    }
  });

  it("uses the FIPS 203 sizes for ML-KEM-768", () => {
    expect(KEM768).toEqual({ publicKey: 1184, privateKey: 2400, ciphertext: 1088, sharedSecret: 32 });
  });

  it("gives each side the right items at each step", () => {
    const ids = (step: number) => ({ a: inventoryAt(step).alice.map((c) => c.id), b: inventoryAt(step).bob.map((c) => c.id) });
    expect(ids(0)).toEqual({ a: ["ek", "dk"], b: [] });
    expect(ids(1).b).toEqual(["ek"]);
    expect(ids(2).b).toEqual(["ek", "K", "c"]);
    expect(ids(3).a).toEqual(["ek", "dk"]);
    expect(ids(4).a).toEqual(["ek", "dk", "K"]);
    expect(ids(6).a).toContain("aes");
    expect(ids(6).b).toContain("aes");
    expect(ids(8).a).toContain("m");
  });

  it("never lets a private key or the secret cross the channel", () => {
    for (let s = 0; s < KEM_STEPS.length; s++) {
      const p = packetAt(s, 1300);
      if (p) expect(["ek", "c", "package"]).toContain(p.label);
      expect(inventoryAt(s).bob.some((c) => c.id === "dk")).toBe(false);
    }
  });

  it("sends packets at steps 2, 4 and 8 in the right direction", () => {
    expect(packetAt(1, 0)).toMatchObject({ from: "alice", label: "ek", bytes: 1184 });
    expect(packetAt(3, 0)).toMatchObject({ from: "bob", label: "c", bytes: 1088 });
    expect(packetAt(7, 1300)).toMatchObject({ from: "bob", label: "package", bytes: 1300 });
    expect(packetAt(0, 0)).toBeNull();
  });

  it("scales packet width with bytes", () => {
    expect(packetWidth(2000)).toBeGreaterThan(packetWidth(1000));
    expect(packetWidth(1)).toBeGreaterThan(0);
    expect(ILLUSTRATIVE_OVERHEAD).toBeGreaterThan(KEM768.ciphertext);
  });
});
