import { describe, expect, it } from "vitest";
import {
  base64ByteLength,
  base64ToHex,
  formatBytes,
  formatBytesHuman,
  formatMs,
  groupHex,
  hexToBase64,
} from "./format";

describe("formatMs", () => {
  it("keeps 3 significant digits", () => {
    expect(formatMs(0.14213)).toBe("0.142 ms");
    expect(formatMs(1.2345)).toBe("1.23 ms");
    expect(formatMs(12.345)).toBe("12.3 ms");
    expect(formatMs(123.45)).toBe("123 ms");
  });
  it("uses separators above one second and handles empties", () => {
    expect(formatMs(1234.5)).toBe("1,235 ms");
    expect(formatMs(0)).toBe("0 ms");
    expect(formatMs(null)).toBe("—");
    expect(formatMs(Number.NaN)).toBe("—");
  });
});

describe("byte formatting", () => {
  it("formats exact byte counts", () => {
    expect(formatBytes(1088)).toBe("1,088 B");
    expect(formatBytes(undefined)).toBe("—");
  });
  it("scales large sizes", () => {
    expect(formatBytesHuman(26214400)).toBe("25.0 MiB");
    expect(formatBytesHuman(512)).toBe("512 B");
  });
});

describe("base64 and hex", () => {
  it("round-trips", () => {
    const hex = "00ff10abcdef";
    expect(base64ToHex(hexToBase64(hex))).toBe(hex);
    expect(base64ToHex("AAEC")).toBe("000102");
  });
  it("rejects invalid hex", () => {
    expect(() => hexToBase64("abc")).toThrow();
    expect(() => hexToBase64("zz")).toThrow();
  });
  it("computes decoded length and groups hex", () => {
    expect(base64ByteLength("AAEC")).toBe(3);
    expect(base64ByteLength("AAE=")).toBe(2);
    expect(base64ByteLength("AA==")).toBe(1);
    expect(groupHex("aabbcc")).toBe("aa bb cc");
    expect(groupHex("aabbccdd", 2)).toBe("aabb ccdd");
  });
});
