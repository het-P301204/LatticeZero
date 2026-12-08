import { describe, expect, it } from "vitest";
import { algorithmCounts } from "./DashboardView";

describe("algorithmCounts", () => {
  it("counts available vs total per category", () => {
    const out = algorithmCounts([
      { id: "ML-KEM-768", category: "kem", provider: "pyca", available: true },
      { id: "ML-KEM-512", category: "kem", provider: "pyca", available: false },
      { id: "ML-DSA-65", category: "signature", provider: "pyca", available: true },
    ]);
    expect(out.find((c) => c.category === "kem")).toMatchObject({ available: 1, total: 2, label: "Key encapsulation" });
    expect(out.find((c) => c.category === "signature")).toMatchObject({ available: 1, total: 1 });
  });
});
