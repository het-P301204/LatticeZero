import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api/client";

const push = vi.fn();
const post = vi.fn();
vi.mock("next/navigation", () => ({ useRouter: () => ({ push }) }));
vi.mock("@/lib/api/client", async (orig) => {
  const actual = await orig<typeof import("@/lib/api/client")>();
  return { ...actual, api: { ...actual.api, post: (...a: unknown[]) => post(...a) } };
});

import { ScanForm, validateScanForm } from "./ScanForm";

beforeEach(() => {
  // Radix Checkbox measures itself; jsdom has no ResizeObserver.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
  push.mockReset();
  post.mockReset();
});

describe("validateScanForm", () => {
  it("requires a target and the authorisation", () => {
    expect(validateScanForm("", false)).toMatchObject({ target: expect.any(String), authorized: expect.any(String) });
    expect(validateScanForm("example.com", true)).toEqual({});
  });
});

describe("ScanForm", () => {
  it("blocks submission without target and authorisation", async () => {
    const user = userEvent.setup();
    render(<ScanForm />);
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    expect(screen.getByText(/Enter a domain/)).toBeInTheDocument();
    expect(screen.getByText(/Confirm that you are authorised/)).toBeInTheDocument();
    expect(post).not.toHaveBeenCalled();
  });

  it("posts and navigates to the scan page", async () => {
    post.mockResolvedValue({ id: "abc", status: "queued" });
    const user = userEvent.setup();
    render(<ScanForm />);
    await user.type(screen.getByLabelText("Target domain or URL"), "example.com");
    await user.click(screen.getByRole("checkbox"));
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    await waitFor(() => expect(push).toHaveBeenCalledWith("/assess/scans/abc"));
    expect(post).toHaveBeenCalledWith("/scans", { target: "example.com", authorized: true });
  });

  it("shows the API error next to the target field", async () => {
    post.mockRejectedValue(new ApiError(422, "validation_error", "Target resolves to a private address."));
    const user = userEvent.setup();
    render(<ScanForm />);
    const input = screen.getByLabelText("Target domain or URL");
    await user.type(input, "http://127.0.0.1");
    await user.click(screen.getByRole("checkbox"));
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByText("Target resolves to a private address.")).toBeInTheDocument();
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(push).not.toHaveBeenCalled();
  });

  it("reports rate limiting with the retry time", async () => {
    post.mockRejectedValue(new ApiError(429, "rate_limited", "Too many scans.", { retryAfter: 30 }));
    const user = userEvent.setup();
    render(<ScanForm />);
    await user.type(screen.getByLabelText("Target domain or URL"), "example.com");
    await user.click(screen.getByRole("checkbox"));
    await user.click(screen.getByRole("button", { name: "Start scan" }));
    expect(await screen.findByText(/try again in 30 seconds/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: /Try again in 30 s/ })).toBeDisabled();
  });
});
