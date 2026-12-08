import { describe, expect, it } from "vitest";
import { breadcrumbFor } from "./nav";

describe("breadcrumbFor", () => {
  it("places a scan result under the website scanner", () => {
    expect(breadcrumbFor("/assess/scans/341bb53e")).toEqual([
      { label: "Security assessment" },
      { label: "Website scanner", href: "/assess/scanner" },
      { label: "Scan result" },
    ]);
  });

  it("places an algorithm page under the explorer", () => {
    expect(breadcrumbFor("/research/algorithms/ml-kem").at(-1)).toEqual({ label: "Algorithm" });
    expect(breadcrumbFor("/research/algorithms/ml-kem")[1]).toEqual({ label: "Algorithm explorer", href: "/research/algorithms" });
  });

  it("shows a plain page without a link to itself", () => {
    expect(breadcrumbFor("/lab/tls")).toEqual([{ label: "Cryptographic lab" }, { label: "Hybrid TLS lab" }]);
  });
});
