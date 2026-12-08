import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { BarList } from "./BarList";

describe("BarList", () => {
  it("shows label and exact count as text for every row", () => {
    render(
      <BarList
        ariaLabel="Group usage"
        emptyText="none"
        items={[
          { label: "X25519MLKEM768", count: 3 },
          { label: "x25519", count: 1 },
        ]}
      />,
    );
    const rows = within(screen.getByRole("list", { name: "Group usage" })).getAllByRole("listitem");
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent("X25519MLKEM768");
    expect(rows[0]).toHaveTextContent("3");
  });
  it("renders the empty text", () => {
    render(<BarList ariaLabel="x" emptyText="Nothing yet" items={[]} />);
    expect(screen.getByText("Nothing yet")).toBeInTheDocument();
  });
});
