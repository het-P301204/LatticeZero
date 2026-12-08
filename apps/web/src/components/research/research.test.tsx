import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { AlgorithmRef } from "@/lib/api/types";
import { AlgorithmExplorer, filterAlgorithms } from "./AlgorithmExplorer";
import { logAxis, orderSpan } from "./chart-kit";
import { Segmented } from "./Segmented";
import {
  algorithmsFor,
  defaultSelection,
  isPqc,
  isSlowVariant,
  quantile,
  quartiles,
  sizeRows,
} from "./benchmarks/bench-utils";

const get = vi.fn();
vi.mock("@/lib/api/client", async (orig) => {
  const actual = await orig<typeof import("@/lib/api/client")>();
  return { ...actual, api: { ...actual.api, get: (...a: unknown[]) => get(...a) } };
});

const algo = (over: Partial<AlgorithmRef>): AlgorithmRef => ({
  id: "X",
  name: "X",
  family: "Family",
  category: "kem",
  standard: [],
  summary: "summary",
  purpose: "purpose",
  parameter_sets: [],
  security_assumptions: "",
  quantum_considerations: "",
  use_cases: [],
  implementation_notes: [],
  migration_alternatives: [],
  quantum_status: "quantum_resistant",
  ...over,
});

const LIST = [
  algo({ id: "ML-KEM-768", name: "ML-KEM-768", family: "Lattice", summary: "Key encapsulation" }),
  algo({ id: "ML-DSA-65", name: "ML-DSA-65", family: "Lattice", category: "signature", summary: "Signing" }),
  algo({ id: "RSA-PSS-3072", name: "RSA-PSS-3072", family: "Integer factorisation", category: "signature", quantum_status: "quantum_vulnerable" }),
];

describe("filterAlgorithms", () => {
  it("combines text, category and status filters", () => {
    expect(filterAlgorithms(LIST, "lattice", new Set(), new Set())).toHaveLength(2);
    expect(filterAlgorithms(LIST, "", new Set(["signature"]), new Set())).toHaveLength(2);
    expect(filterAlgorithms(LIST, "", new Set(["signature"]), new Set(["quantum_vulnerable"]))).toEqual([LIST[2]]);
    expect(filterAlgorithms(LIST, "nothing like this", new Set(), new Set())).toHaveLength(0);
  });
});

describe("AlgorithmExplorer", () => {
  beforeEach(() => get.mockReset());

  it("lists entries and filters by search and chips", async () => {
    get.mockResolvedValue(LIST);
    const user = userEvent.setup();
    render(<AlgorithmExplorer />);
    expect(await screen.findByRole("heading", { name: "ML-KEM-768" })).toBeInTheDocument();
    expect(screen.getByText("3 of 3 algorithms")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Signature" }));
    expect(screen.getByText("2 of 3 algorithms")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Quantum-vulnerable" }));
    expect(screen.getByText("1 of 3 algorithms")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Quantum-vulnerable" })).toHaveAttribute("aria-pressed", "true");

    await user.type(screen.getByLabelText("Search algorithms"), "zzz");
    expect(await screen.findByText("No algorithms match")).toBeInTheDocument();
  });

  it("shows an error with retry when the request fails", async () => {
    get.mockRejectedValueOnce(new Error("boom"));
    get.mockResolvedValueOnce(LIST);
    const user = userEvent.setup();
    render(<AlgorithmExplorer />);
    expect(await screen.findByRole("alert")).toHaveTextContent("boom");
    await user.click(screen.getByRole("button", { name: /try again/i }));
    await waitFor(() => expect(screen.getByText("3 of 3 algorithms")).toBeInTheDocument());
  });
});

describe("Segmented", () => {
  it("is a radio group that changes value", async () => {
    const onChange = vi.fn();
    const user = userEvent.setup();
    render(
      <Segmented label="Pick" value="a" onValueChange={onChange} options={[{ value: "a", label: "A" }, { value: "b", label: "B" }]} />,
    );
    expect(screen.getByRole("radio", { name: "A" })).toBeChecked();
    await user.click(screen.getByRole("radio", { name: "B" }));
    expect(onChange).toHaveBeenCalledWith("b");
  });
});

describe("bench utils", () => {
  it("flags slow SLH-DSA s variants only", () => {
    expect(isSlowVariant("SLH-DSA-SHA2-128s")).toBe(true);
    expect(isSlowVariant("SLH-DSA-SHAKE-256s")).toBe(true);
    expect(isSlowVariant("SLH-DSA-SHA2-128f")).toBe(false);
    expect(isSlowVariant("ML-DSA-65")).toBe(false);
  });

  it("classifies PQC versus classical", () => {
    expect(isPqc("ML-KEM-768")).toBe(true);
    expect(isPqc("hybrid")).toBe(true);
    expect(isPqc("Ed25519")).toBe(false);
    expect(isPqc("classical")).toBe(false);
  });

  it("scopes algorithms to the category using capabilities", () => {
    const caps = [
      { id: "ML-KEM-768", category: "kem" as const, provider: "pyca", available: true },
      { id: "ML-KEM-512", category: "kem" as const, provider: "openssl-evp", available: false },
      { id: "Ed25519", category: "signature" as const, provider: "pyca", available: true },
    ];
    const kem = algorithmsFor("kem", caps);
    expect(kem.map((k) => k.id)).toEqual(["ML-KEM-768", "ML-KEM-512"]);
    expect(defaultSelection("kem", kem)).toEqual(["ML-KEM-768"]);
    expect(algorithmsFor("tls", undefined).map((t) => t.id)).toEqual(["classical", "hybrid"]);
  });

  it("computes quantiles from samples", () => {
    expect(quantile([1, 2, 3, 4, 5], 0.5)).toBe(3);
    expect(quartiles([1, 2, 3, 4, 5])).toEqual({ q1: 2, median: 3, q3: 4 });
    expect(Number.isNaN(quantile([], 0.5))).toBe(true);
  });

  it("keeps measured and reference sizes apart and never invents values", () => {
    const rows = sizeRows(
      [{ algorithm: "ML-KEM-768", public_key: 1184, private_key: 2400, ciphertext: 1088, signature: null, shared_secret: 32, source: "measured" }],
      [{ algorithm: "ML-KEM-768", public_key: 1184, private_key: 2400, ciphertext: 1088, signature: null, source: "FIPS 203 Table 3" }],
      "payload",
    );
    expect(rows).toEqual([{ algorithm: "ML-KEM-768", measured: 1088, reference: 1088 }]);
    expect(sizeRows([], [], "public_key")).toEqual([]);
  });
});

describe("chart-kit", () => {
  it("builds a log axis of whole powers of ten", () => {
    expect(logAxis([0.03, 4.2])?.ticks).toEqual([0.01, 0.1, 1, 10]);
    expect(logAxis([0, -1])).toBeNull();
  });
  it("measures the span in orders of magnitude", () => {
    expect(orderSpan([1, 1000])).toBeCloseTo(3);
    expect(orderSpan([5])).toBe(0);
  });
});
