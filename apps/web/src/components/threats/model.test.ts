import { describe, expect, it } from "vitest";
import { ALGORITHM_IDS, ALGORITHMS, URGENCY_RULES, computeMosca, timelineLayout, type MoscaInput } from "./model";

const base: MoscaInput = { x: 10, y: 5, z: 20, algorithm: "RSA-2048", sensitivity: "moderate" };

describe("computeMosca: Shor-vulnerable algorithms", () => {
  it("is Low with a comfortable margin", () => {
    const r = computeMosca(base);
    expect(r.exposed).toBe(false);
    expect(r.marginYears).toBe(5);
    expect(r.exposureYears).toBe(0);
    expect(r.urgency).toBe("low");
  });

  it("is Moderate when the margin is thinner than the sensitivity threshold", () => {
    expect(computeMosca({ ...base, z: 16 }).urgency).toBe("moderate"); // margin 1 < 2
    expect(computeMosca({ ...base, z: 17 }).urgency).toBe("low"); // margin 2 meets 2
  });

  it("is High when exposed by less than the act-now threshold", () => {
    const r = computeMosca({ ...base, z: 13 }); // exposure 2 < 3
    expect(r.exposed).toBe(true);
    expect(r.exposureYears).toBe(2);
    expect(r.urgency).toBe("high");
  });

  it("is Act now once exposure reaches the threshold", () => {
    expect(computeMosca({ ...base, z: 12 }).urgency).toBe("act-now"); // exposure 3
  });

  it("treats X + Y = Z as not exposed", () => {
    const r = computeMosca({ ...base, z: 15 });
    expect(r.exposed).toBe(false);
    expect(r.marginYears).toBe(0);
    expect(r.urgency).toBe("moderate");
  });

  it("is more urgent for more sensitive data in the same situation", () => {
    const order = ["low", "moderate", "high", "act-now"];
    const at = (sensitivity: MoscaInput["sensitivity"]) => order.indexOf(computeMosca({ ...base, z: 13, sensitivity }).urgency);
    expect(at("low")).toBeLessThanOrEqual(at("moderate"));
    expect(at("moderate")).toBeLessThanOrEqual(at("high"));
    expect(at("high")).toBeLessThanOrEqual(at("critical"));
    expect(at("critical")).toBe(3);
    expect(at("low")).toBe(2);
  });

  it.each(["RSA-2048", "ECDH-P256", "X25519"] as const)("%s is quantum relevant", (algorithm) => {
    expect(computeMosca({ ...base, algorithm, z: 1 }).quantumRelevant).toBe(true);
    expect(computeMosca({ ...base, algorithm, z: 1 }).urgency).toBe("act-now");
  });

  it("clamps negative inputs to zero", () => {
    const r = computeMosca({ ...base, x: -3, y: -1, z: -2 });
    expect(r.required).toBe(0);
    expect(r.exposureYears).toBe(0);
  });
});

describe("computeMosca: other algorithms", () => {
  const worst = { x: 50, y: 20, z: 1, sensitivity: "critical" as const };

  it.each(["ML-KEM-768", "X25519MLKEM768", "AES-256"] as const)("%s stays Low even in the worst timeline", (algorithm) => {
    const r = computeMosca({ ...worst, algorithm });
    expect(r.urgency).toBe("low");
    expect(r.quantumRelevant).toBe(false);
    expect(r.exposed).toBe(true);
  });

  it("caps AES-128 at Moderate and only for sensitive, exposed data", () => {
    expect(computeMosca({ ...worst, algorithm: "AES-128" }).urgency).toBe("moderate");
    expect(computeMosca({ ...worst, algorithm: "AES-128", sensitivity: "low" }).urgency).toBe("low");
    expect(computeMosca({ ...base, algorithm: "AES-128", sensitivity: "high" }).urgency).toBe("low");
  });

  it("describes every algorithm and never claims certainty", () => {
    for (const id of ALGORITHM_IDS) {
      expect(ALGORITHMS[id].detail.length).toBeGreaterThan(40);
      expect(ALGORITHMS[id].detail).not.toMatch(/\bwill be broken\b|\bguaranteed\b|\bunbreakable\b/i);
    }
  });
});

describe("timelineLayout", () => {
  it("orders points along a normalised axis", () => {
    const t = timelineLayout({ x: 10, y: 5, z: 20 });
    expect(t.points.map((p) => p.id)).toEqual(["today", "migration", "required", "crqc"]);
    expect(t.points[0].at).toBe(0);
    for (const p of t.points) {
      expect(p.at).toBeGreaterThanOrEqual(0);
      expect(p.at).toBeLessThanOrEqual(1);
    }
    expect(t.points[1].at).toBeLessThan(t.points[2].at);
    expect(t.exposure).toBeNull();
  });

  it("reports the exposure window between Z and X + Y", () => {
    const t = timelineLayout({ x: 10, y: 5, z: 8 });
    expect(t.exposure).not.toBeNull();
    const z = t.points.find((p) => p.id === "crqc")!.at;
    const req = t.points.find((p) => p.id === "required")!.at;
    expect(t.exposure).toEqual({ from: z, to: req });
  });

  it("keeps a minimum axis length", () => {
    expect(timelineLayout({ x: 1, y: 1, z: 1 }).axisMax).toBeGreaterThanOrEqual(10);
  });
});

describe("URGENCY_RULES", () => {
  it("is shown to the user and states that Z is an assumption", () => {
    expect(URGENCY_RULES.length).toBeGreaterThan(3);
    expect(URGENCY_RULES.join(" ")).toMatch(/assumption/i);
  });
});
