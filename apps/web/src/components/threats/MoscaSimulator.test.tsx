import { fireEvent, render, screen } from "@testing-library/react";
import { beforeAll, describe, expect, it } from "vitest";
import { MoscaSimulator } from "./MoscaSimulator";

beforeAll(() => {
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
});

const slider = (name: RegExp) => screen.getByRole("slider", { name });
const press = (el: HTMLElement, key: string, times = 1) => {
  for (let i = 0; i < times; i++) fireEvent.keyDown(el, { key });
};
const urgency = () => screen.getByTestId("urgency").textContent;

describe("MoscaSimulator", () => {
  it("is labelled an educational simulation and says Z is an assumption", () => {
    render(<MoscaSimulator />);
    expect(screen.getByText("Educational simulation")).toBeInTheDocument();
    expect(screen.getByText(/Your assumption, not a forecast/)).toBeInTheDocument();
  });

  it("labels sliders with their values", () => {
    render(<MoscaSimulator />);
    expect(slider(/X: data must stay/)).toHaveAttribute("aria-valuetext", "10 years");
    expect(slider(/Y: migration/)).toHaveAttribute("aria-valuetext", "5 years");
    expect(slider(/Z: your assumed/)).toHaveAttribute("aria-valuetext", "15 years");
  });

  it("changes the urgency text as sliders move", () => {
    render(<MoscaSimulator />);
    const before = screen.getByTestId("urgency-text").textContent;
    expect(urgency()).toBe("Moderate"); // X+Y = 15, Z = 15, thin margin

    press(slider(/Z: your assumed/), "ArrowLeft", 5); // Z = 10: exposed by 5 years
    expect(urgency()).toBe("Act now");
    expect(screen.getByTestId("urgency-text").textContent).not.toBe(before);
    expect(screen.getByText(/X \+ Y = 15 > Z = 10/)).toBeInTheDocument();

    press(slider(/Z: your assumed/), "ArrowRight", 15); // Z = 25: margin 10
    expect(urgency()).toBe("Low");
  });

  it("responds to the data lifetime slider", () => {
    render(<MoscaSimulator />);
    press(slider(/X: data must stay/), "ArrowRight", 10); // X = 20, X+Y = 25 > 15
    expect(urgency()).toBe("Act now");
    press(slider(/X: data must stay/), "ArrowLeft", 20);
    expect(urgency()).toBe("Low");
  });

  it("shows the computation rules and an algorithm-specific explanation", () => {
    render(<MoscaSimulator />);
    expect(screen.getByText(/Exposure window = max\(0, X \+ Y − Z\)/)).toBeInTheDocument();
    expect(screen.getAllByText(/Vulnerable to Shor/i).length).toBeGreaterThan(0);
  });

  it("describes the timeline for assistive technology", () => {
    render(<MoscaSimulator />);
    const img = screen.getByRole("img", { name: /Timeline over/ });
    expect(img.getAttribute("aria-label")).toMatch(/Hypothetical CRQC \(your assumption\)/);
  });

  it("offers NIST IR 8547 dates as policy context", () => {
    render(<MoscaSimulator />);
    const link = screen.getByRole("link", { name: /NIST IR 8547/ });
    expect(link).toHaveAttribute("href", expect.stringContaining("csrc.nist.gov"));
    fireEvent.click(screen.getByRole("switch", { name: /Show NIST IR 8547 transition dates/ }));
    expect(screen.getByText(/policy dates, not a CRQC forecast/)).toBeInTheDocument();
  });
});
