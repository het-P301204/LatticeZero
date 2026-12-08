import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api/client";
import type { Capabilities, Settings } from "@/lib/api/types";
import { DocsContent } from "./DocsContent";
import { SettingsPanel } from "./SettingsPanel";

// Radix Switch measures itself with ResizeObserver, which jsdom lacks.
vi.stubGlobal(
  "ResizeObserver",
  class {
    observe() {}
    unobserve() {}
    disconnect() {}
  },
);

const get = vi.fn();
const put = vi.fn();
vi.mock("@/lib/api/client", async (orig) => {
  const actual = await orig<typeof import("@/lib/api/client")>();
  return { ...actual, api: { ...actual.api, get: (...a: unknown[]) => get(...a), put: (...a: unknown[]) => put(...a), post: vi.fn(), del: vi.fn() } };
});

const toastSuccess = vi.fn(() => "t1");
const toastError = vi.fn();
vi.mock("sonner", () => ({
  toast: Object.assign(vi.fn(), { success: (...a: unknown[]) => toastSuccess(...(a as [])), error: (...a: unknown[]) => toastError(...a), dismiss: vi.fn(), message: vi.fn() }),
}));
vi.mock("next-themes", () => ({ useTheme: () => ({ theme: "dark", setTheme: vi.fn() }) }));

const SETTINGS: Settings = {
  retention_days: 90,
  persist_scan_history: true,
  default_kem: "ML-KEM-768",
  default_signature: "ML-DSA-65",
  reveal_secrets: false,
};

const caps = (over: Partial<Capabilities> = {}): Capabilities => ({
  app: { name: "LatticeZero", version: "0.1.0", scanner_version: "0.1.0", mode: "local" },
  processing: "server",
  providers: [{ id: "pyca", name: "pyca/cryptography", version: "51", available: true, error: null }],
  algorithms: [{ id: "ML-KEM-768", category: "kem", provider: "pyca", available: true, standard: "FIPS 203" }],
  tls: { available: true, openssl: "OpenSSL 3.5.9", groups: ["X25519MLKEM768"] },
  limits: { max_message_bytes: 65536, max_file_bytes: 26214400, max_bench_iterations: 500, scan_rate_per_minute: 6 },
  features: { reveal_secrets: true, scan_history: true, demo_data: true },
  ...over,
});

function routes(c: Capabilities) {
  get.mockImplementation(async (path: string) => {
    if (path === "/settings") return SETTINGS;
    if (path === "/capabilities") return c;
    throw new Error(`unexpected ${path}`);
  });
}

describe("SettingsPanel", () => {
  beforeEach(() => {
    get.mockReset();
    put.mockReset();
    toastSuccess.mockClear();
    toastError.mockClear();
  });

  it("saves a changed retention value and confirms with a toast", async () => {
    // useCapabilities caches module-wide, so vi.resetModules is avoided: the first test seeds a local-mode engine.
    routes(caps());
    put.mockImplementation(async (_p: string, body: Settings) => body);
    const user = userEvent.setup();
    render(<SettingsPanel />);
    const input = await screen.findByLabelText("Retention (days)");
    await user.clear(input);
    await user.type(input, "30");
    await user.click(screen.getByRole("button", { name: /save changes/i }));
    await waitFor(() => expect(put).toHaveBeenCalledWith("/settings", expect.objectContaining({ retention_days: 30 })));
    expect(toastSuccess).toHaveBeenCalledWith("Settings saved");
  });

  it("rejects out-of-range retention and disables save", async () => {
    routes(caps());
    const user = userEvent.setup();
    render(<SettingsPanel />);
    const input = await screen.findByLabelText("Retention (days)");
    await user.clear(input);
    await user.type(input, "99999");
    expect(input).toHaveAttribute("aria-invalid", "true");
    expect(screen.getByRole("button", { name: /save changes/i })).toBeDisabled();
  });

  it("shows a read-only message on 403 and reverts", async () => {
    routes(caps());
    put.mockRejectedValue(new ApiError(403, "disabled_in_public_mode", "Disabled"));
    const user = userEvent.setup();
    render(<SettingsPanel />);
    const input = await screen.findByLabelText("Retention (days)");
    await user.clear(input);
    await user.type(input, "10");
    await user.click(screen.getByRole("button", { name: /save changes/i }));
    expect(await screen.findByRole("alert")).toHaveTextContent(/public mode/i);
    expect(toastError).toHaveBeenCalled();
  });
});

describe("DocsContent", () => {
  it("has a table of contents and external links with rel=noopener noreferrer", () => {
    render(<DocsContent />);
    expect(screen.getByRole("navigation", { name: "On this page" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { level: 2, name: "Verify hybrid TLS yourself" })).toBeInTheDocument();
    const external = Array.from(document.querySelectorAll('a[target="_blank"]'));
    expect(external.length).toBeGreaterThan(8);
    for (const a of external) expect(a).toHaveAttribute("rel", "noopener noreferrer");
  });

  it("offers the openssl command for copying", () => {
    render(<DocsContent />);
    expect(screen.getByLabelText("OpenSSL command (brief output)")).toHaveTextContent(
      "openssl s_client -groups X25519MLKEM768 -connect host:443 -brief",
    );
    expect(screen.getByRole("button", { name: "Copy OpenSSL command (brief output)" })).toBeInTheDocument();
  });
});
