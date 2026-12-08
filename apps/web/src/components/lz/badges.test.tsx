import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ConfidenceBadge, SeverityBadge, SizeBadge, StatusPill, TimingBadge } from "./badges";

describe("SeverityBadge", () => {
  it.each([
    ["critical", "Critical"],
    ["high", "High"],
    ["medium", "Medium"],
    ["low", "Low"],
    ["info", "Info"],
  ] as const)("shows a text label for %s, not colour alone", (severity, text) => {
    const { container } = render(<SeverityBadge severity={severity} />);
    expect(screen.getByText(text)).toBeInTheDocument();
    expect(container.querySelector("svg")).toHaveAttribute("aria-hidden", "true");
  });
});

describe("measurement badges", () => {
  it("formats timing with 3 significant digits", () => {
    render(<TimingBadge ms={0.14213} />);
    expect(screen.getByText("0.142 ms")).toBeInTheDocument();
  });
  it("formats sizes", () => {
    render(<SizeBadge bytes={1088} />);
    expect(screen.getByText("1,088 B")).toBeInTheDocument();
  });
});

describe("StatusPill and ConfidenceBadge", () => {
  it("renders children as visible text", () => {
    render(<StatusPill tone="success">Verified</StatusPill>);
    expect(screen.getByText("Verified")).toBeVisible();
  });
  it("labels confidence", () => {
    render(<ConfidenceBadge confidence="medium" />);
    expect(screen.getByText("Medium confidence")).toBeInTheDocument();
  });
});
