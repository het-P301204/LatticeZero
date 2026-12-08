import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { Finding } from "@/lib/api/types";
import { FindingsList } from "./FindingsList";

const f = (id: string, severity: Finding["severity"]): Finding => ({
  id,
  title: `Title ${id}`,
  severity,
  category: "protocol",
  description: "Desc",
  evidence: [{ label: "Group", value: "x25519" }],
  business_impact: "Impact text",
  remediation: "Remediation text",
  references: [{ label: "RFC", url: "https://example.com/rfc" }],
  confidence: "high",
});

describe("FindingsList", () => {
  const findings = [f("LZ-A", "low"), f("LZ-B", "critical"), f("LZ-C", "low")];

  it("orders by severity and filters", async () => {
    const user = userEvent.setup();
    render(<FindingsList findings={findings} />);
    const items = screen.getAllByRole("listitem");
    expect(items[0]).toHaveTextContent("LZ-B");
    await user.click(screen.getByRole("button", { name: "Low (2)" }));
    expect(screen.queryByText("Title LZ-B")).not.toBeInTheDocument();
    expect(screen.getByText("Title LZ-A")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Low (2)" })).toHaveAttribute("aria-pressed", "true");
  });

  it("expands evidence, impact and remediation", async () => {
    const user = userEvent.setup();
    render(<FindingsList findings={[f("LZ-A", "high")]} />);
    expect(screen.queryByText("Remediation text")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Title LZ-A/ }));
    expect(screen.getByText("Remediation text")).toBeInTheDocument();
    expect(screen.getByText("Impact text")).toBeInTheDocument();
    expect(screen.getByText("x25519")).toBeInTheDocument();
  });

  it("shows an empty message", () => {
    render(<FindingsList findings={[]} />);
    expect(screen.getByText(/No findings were raised/)).toBeInTheDocument();
  });
});
