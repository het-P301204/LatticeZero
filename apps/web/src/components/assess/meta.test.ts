import { describe, expect, it } from "vitest";
import type { ScanSummary } from "@/lib/api/types";
import { BANDS, fileSafe, filterAndSortScans, formatElapsed, PQC_STATUS } from "./meta";

const scan = (over: Partial<ScanSummary>): ScanSummary => ({
  id: "x",
  target: "a.example",
  host: "a.example",
  status: "completed",
  pqc_status: "classical_only",
  score: 40,
  coverage: 80,
  band: "developing",
  created_at: "2026-01-01T00:00:00Z",
  finished_at: null,
  is_demo: false,
  ...over,
});

describe("PQC status wording", () => {
  it("maps hybrid_not_negotiated to the exact friendly text", () => {
    expect(PQC_STATUS.hybrid_not_negotiated.headline).toBe("Hybrid key exchange not negotiated under tested conditions");
  });
  it("never claims quantum-safe", () => {
    for (const info of Object.values(PQC_STATUS)) {
      expect(`${info.headline} ${info.detail}`.toLowerCase()).not.toContain("quantum-safe");
    }
  });
});

describe("BANDS", () => {
  it("covers 0 to 100 with no gaps", () => {
    expect(BANDS[0].range[0]).toBe(0);
    expect(BANDS[BANDS.length - 1].range[1]).toBe(100);
    for (let i = 1; i < BANDS.length; i++) expect(BANDS[i].range[0]).toBe(BANDS[i - 1].range[1] + 1);
  });
});

describe("filterAndSortScans", () => {
  const items = [
    scan({ id: "1", target: "b.example", score: 10 }),
    scan({ id: "2", target: "a.example", score: null }),
    scan({ id: "3", target: "c.example", score: 90, pqc_status: "hybrid_confirmed" }),
  ];
  it("sorts with empty values last in both directions", () => {
    expect(filterAndSortScans(items, "", "score", "desc").map((s) => s.id)).toEqual(["3", "1", "2"]);
    expect(filterAndSortScans(items, "", "score", "asc").map((s) => s.id)).toEqual(["1", "3", "2"]);
  });
  it("searches target and friendly status", () => {
    expect(filterAndSortScans(items, "hybrid confirmed", "target", "asc").map((s) => s.id)).toEqual(["3"]);
    expect(filterAndSortScans(items, "B.EXAMPLE", "target", "asc").map((s) => s.id)).toEqual(["1"]);
  });
  it("does not mutate the input", () => {
    const copy = items.map((s) => s.id);
    filterAndSortScans(items, "", "target", "desc");
    expect(items.map((s) => s.id)).toEqual(copy);
  });
});

describe("helpers", () => {
  it("formats elapsed time", () => {
    expect(formatElapsed(7.9)).toBe("7 s");
    expect(formatElapsed(65)).toBe("1 min 05 s");
  });
  it("makes filename-safe hosts", () => {
    expect(fileSafe("https://Example.com/a b")).toBe("Example.com_a_b");
  });
});
