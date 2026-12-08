import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SegmentedBar } from "./SegmentedBar";

describe("SegmentedBar", () => {
  it("labels awarded, missing and unknown in text, not colour alone", () => {
    render(<SegmentedBar awarded={20} missing={10} unknown={5} />);
    expect(screen.getByRole("img", { name: "20 points awarded, 10 missing, 5 unknown, of 35" })).toBeInTheDocument();
    expect(screen.getByText("Awarded")).toBeInTheDocument();
    expect(screen.getByText("Missing")).toBeInTheDocument();
    expect(screen.getByText("Unknown")).toBeInTheDocument();
  });
  it("omits zero-width segments", () => {
    const { container } = render(<SegmentedBar awarded={35} missing={0} unknown={0} />);
    expect(container.querySelectorAll("[data-segment]")).toHaveLength(1);
  });
});
