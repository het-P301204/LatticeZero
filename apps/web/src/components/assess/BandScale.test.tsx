import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { BandScale } from "./BandScale";

describe("BandScale", () => {
  it("lists all five bands as text and marks the current one", () => {
    render(<BandScale score={62} bandId="transitioning" />);
    const list = screen.getByRole("list", { name: "Readiness bands" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(5);
    const current = within(list).getByText("Transitioning").closest("li");
    expect(current).toHaveAttribute("aria-current", "true");
    expect(within(current!).getByText("(this scan)")).toBeInTheDocument();
    expect(within(list).getByText("High observed readiness").closest("li")).not.toHaveAttribute("aria-current");
  });
  it("shows the score on the marker", () => {
    render(<BandScale score={62} bandId="transitioning" />);
    expect(within(screen.getByTestId("band-marker")).getByText("62")).toBeInTheDocument();
  });
});
