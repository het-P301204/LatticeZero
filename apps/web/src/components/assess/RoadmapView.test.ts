import { describe, expect, it } from "vitest";
import type { MigrationStage, Recommendation } from "@/lib/api/types";
import { filterStages } from "./RoadmapView";

const rec = (id: string, priority: Recommendation["priority"]): Recommendation => ({
  id,
  finding_id: null,
  title: id,
  description: "",
  technical_impact: "",
  priority,
  action: "",
  dependencies: [],
  compatibility: "",
  complexity: "low",
  verification: "",
  references: [],
});

const stages: MigrationStage[] = [
  { id: 1, key: "discovery", name: "Discovery", summary: "", recommendations: [rec("A", "high"), rec("B", "low")] },
  { id: 2, key: "prioritisation", name: "Prioritisation", summary: "", recommendations: [rec("C", "low")] },
];

describe("filterStages", () => {
  it("keeps all stages and filters recommendations by priority", () => {
    const out = filterStages(stages, "low");
    expect(out).toHaveLength(2);
    expect(out[0].recommendations.map((r) => r.id)).toEqual(["B"]);
    expect(out[1].recommendations.map((r) => r.id)).toEqual(["C"]);
  });
  it("returns everything for all", () => {
    expect(filterStages(stages, "all")).toBe(stages);
  });
});
