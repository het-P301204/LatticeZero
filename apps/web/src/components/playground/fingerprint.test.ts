import { describe, expect, it } from "vitest";
import { coeffTone, glyphFromHex, hash32, truncHex } from "./fingerprint";

describe("glyphFromHex", () => {
  it("is deterministic", () => {
    expect(glyphFromHex("3f9a1c7e5b20d486")).toEqual(glyphFromHex("3f9a1c7e5b20d486"));
  });
  it("differs for different fingerprints", () => {
    expect(glyphFromHex("3f9a1c7e5b20d486").cells).not.toEqual(glyphFromHex("c0ffee11deadbeef").cells);
  });
  it("is a 5x5 grid mirrored left to right", () => {
    const { cells, tone } = glyphFromHex("3f9a1c7e5b20d486");
    expect(cells).toHaveLength(25);
    for (let r = 0; r < 5; r++) {
      expect(cells[r * 5]).toBe(cells[r * 5 + 4]);
      expect(cells[r * 5 + 1]).toBe(cells[r * 5 + 3]);
    }
    expect(tone).toBeGreaterThanOrEqual(0);
    expect(tone).toBeLessThanOrEqual(1);
  });
  it("tolerates empty and non-hex input", () => {
    expect(glyphFromHex("")).toEqual(glyphFromHex("0"));
    expect(glyphFromHex("zz").cells).toHaveLength(25);
  });
});

describe("helpers", () => {
  it("hash32 and coeffTone are stable and in range", () => {
    expect(hash32("alice")).toBe(hash32("alice"));
    expect(hash32("alice")).not.toBe(hash32("bob"));
    for (let i = 0; i < 20; i++) {
      const t = coeffTone(hash32("x"), i);
      expect(t).toBeGreaterThanOrEqual(0);
      expect(t).toBeLessThan(1);
    }
  });
  it("truncHex shortens long values only", () => {
    expect(truncHex("abcd", 2)).toBe("abcd");
    expect(truncHex("abcdef0123", 2)).toBe("abcd…");
  });
});
