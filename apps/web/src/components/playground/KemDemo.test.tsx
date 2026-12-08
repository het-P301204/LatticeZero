import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";

const caps = vi.hoisted(() => ({
  value: { loading: false, offline: false, data: { algorithms: [{ id: "ML-KEM-768", available: true }] }, refresh: () => Promise.resolve() } as Record<string, unknown>,
}));
const post = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api/hooks", () => ({ useCapabilities: () => caps.value }));
vi.mock("@/lib/api/client", async (orig) => ({ ...(await orig<typeof import("@/lib/api/client")>()), api: { post } }));

import { KemDemo } from "./KemDemo";

const b64 = (s: string) => btoa(s);

function answer(path: string): unknown {
  switch (path) {
    case "/kem/keygen":
      return {
        algorithm: "ML-KEM-768",
        provider: "pyca",
        public_key_pem: "PUB",
        private_key_pem: "PRIVATE-KEY-SECRET",
        public_key_b64: b64("pk-bytes"),
        fingerprint: "12".repeat(32),
        sizes: { public_key: 1184, private_key: 2400, ciphertext: 1088, shared_secret: 32 },
        timing_ms: { keygen: 0.25 },
      };
    case "/kem/encapsulate":
      return { algorithm: "ML-KEM-768", ciphertext_b64: b64("ct"), secret_fingerprint: "feedfacecafebeef", sizes: { ciphertext: 1088, shared_secret: 32 }, timing_ms: { encapsulate: 0.2 } };
    case "/kem/decapsulate":
      return { algorithm: "ML-KEM-768", secret_fingerprint: "feedfacecafebeef", timing_ms: { decapsulate: 0.3 } };
    case "/encryption/encrypt":
      return {
        algorithm: "ML-KEM-768",
        kdf: "HKDF-SHA-384",
        aead: "AES-256-GCM",
        package_b64: b64("package"),
        armored: "",
        fields: { version: 1, kem_ciphertext_b64: b64("k"), salt_b64: b64("salt"), nonce_b64: b64("nonce"), metadata: { type: "message", created_at: "" }, ciphertext_b64: b64("ct"), tag_b64: b64("tag") },
        sizes: { plaintext: 27, kem_ciphertext: 1088, header: 1220, package: 1263, overhead: 1236 },
        timing_ms: { encapsulate: 0.1, kdf: 0.01, encrypt: 0.02, total: 0.2 },
      };
    default:
      return { plaintext: "Meet at the lattice, 09:00.", algorithm: "ML-KEM-768", metadata: {}, authenticated: true, timing_ms: { decapsulate: 0.1, kdf: 0.01, decrypt: 0.02, total: 0.2 } };
  }
}

beforeEach(() => {
  post.mockReset();
  post.mockImplementation(async (path: string) => answer(path));
  caps.value = { loading: false, offline: false, data: { algorithms: [{ id: "ML-KEM-768", available: true }] }, refresh: () => Promise.resolve() };
});

const live = () => document.querySelector('[aria-live="polite"]')!.textContent;

describe("KemDemo", () => {
  it("starts on step 1 as an illustration", () => {
    render(<KemDemo />);
    expect(live()).toContain("Step 1 of 9: Key generation");
    expect(screen.getAllByText("Illustration").length).toBeGreaterThan(0);
    expect(screen.getByRole("img", { name: /Step 1 of 9/ })).toBeInTheDocument();
  });

  it("steps with Next and Previous and announces each step", async () => {
    const user = userEvent.setup();
    render(<KemDemo />);
    await user.click(screen.getByRole("button", { name: "Next step" }));
    expect(live()).toContain("Step 2 of 9: Public key transfer");
    await user.click(screen.getByRole("button", { name: "Next step" }));
    expect(live()).toContain("Step 3 of 9: Encapsulation");
    await user.click(screen.getByRole("button", { name: "Previous step" }));
    expect(live()).toContain("Step 2 of 9");
    expect(screen.getByRole("button", { name: "Previous step" })).toBeEnabled();
    await user.click(screen.getByRole("button", { name: "Restart" }));
    expect(live()).toContain("Step 1 of 9");
    expect(screen.getByRole("button", { name: "Previous step" })).toBeDisabled();
  });

  it("jumps with the step scrubber and disables Next on the last step", async () => {
    const user = userEvent.setup();
    render(<KemDemo />);
    await user.click(screen.getByRole("button", { name: /Go to step 9: Decryption/ }));
    expect(live()).toContain("Step 9 of 9");
    expect(screen.getByRole("button", { name: "Next step" })).toBeDisabled();
    expect(screen.getByRole("button", { name: /Go to step 9/ })).toHaveAttribute("aria-current", "step");
  });

  it("supports keyboard shortcuts on the region", async () => {
    const user = userEvent.setup();
    render(<KemDemo />);
    const region = screen.getByRole("region", { name: /interactive walkthrough/ });
    region.focus();
    await user.keyboard("{ArrowRight}{ArrowRight}");
    expect(live()).toContain("Step 3 of 9");
    await user.keyboard("{ArrowLeft}");
    expect(live()).toContain("Step 2 of 9");
    await user.keyboard("{End}");
    expect(live()).toContain("Step 9 of 9");
    await user.keyboard("r");
    expect(live()).toContain("Step 1 of 9");
    await user.keyboard(" ");
    expect(screen.getByRole("button", { name: "Pause" })).toBeInTheDocument();
  });

  it("auto-plays to the next step", async () => {
    vi.useFakeTimers();
    try {
      render(<KemDemo />);
      act(() => screen.getByRole("button", { name: "Play" }).click());
      act(() => void vi.advanceTimersByTime(4300));
      expect(live()).toContain("Step 2 of 9");
      act(() => screen.getByRole("button", { name: "Pause" }).click());
      act(() => void vi.advanceTimersByTime(20000));
      expect(live()).toContain("Step 2 of 9");
    } finally {
      vi.useRealTimers();
    }
  });

  it("explains inputs, outputs and the standard for the step", () => {
    render(<KemDemo />);
    expect(screen.getByText(/FIPS 203 §7.1, Algorithm 19/)).toBeInTheDocument();
    expect(screen.getByText("Encapsulation key ek (public)")).toBeInTheDocument();
  });
});

describe("KemDemo real operations", () => {
  it("is unavailable, with a reason, when the engine is offline", () => {
    caps.value = { loading: false, offline: true, data: null, refresh: () => Promise.resolve() };
    render(<KemDemo />);
    expect(screen.getByRole("switch", { name: /Use real operations/ })).toBeDisabled();
    expect(screen.getByText(/engine is offline/i)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Retry" })).toBeInTheDocument();
  });

  it("runs the real chain and binds real values without exposing secrets", async () => {
    const user = userEvent.setup();
    render(<KemDemo />);
    await user.click(screen.getByRole("switch", { name: /Use real operations/ }));
    await waitFor(() => expect(screen.getAllByText("Real operation · measured").length).toBeGreaterThan(0));
    expect(post.mock.calls.map((c) => c[0])).toEqual(["/kem/keygen", "/kem/encapsulate", "/kem/decapsulate", "/encryption/encrypt", "/encryption/decrypt"]);

    // Step 1 shows the real public key fingerprint and timing.
    expect(screen.getByText("12".repeat(32))).toBeInTheDocument();
    expect(screen.getByText("0.250 ms")).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /Go to step 6/ }));
    const panel = screen.getByRole("heading", { name: "Shared secret established" }).closest("div")!.parentElement!;
    expect(within(panel).getByText("Fingerprints match")).toBeInTheDocument();

    expect(document.body.textContent).not.toContain("PRIVATE-KEY-SECRET");
  });

  it("shows why a real run failed and keeps the illustration", async () => {
    const { ApiError } = await import("@/lib/api/client");
    post.mockRejectedValue(new ApiError(503, "engine_unavailable", "Engine is starting."));
    const user = userEvent.setup();
    render(<KemDemo />);
    await user.click(screen.getByRole("switch", { name: /Use real operations/ }));
    await waitFor(() => expect(screen.getByText(/Real run failed: Engine is starting\./)).toBeInTheDocument());
    expect(screen.getAllByText("Illustration").length).toBeGreaterThan(0);
  });
});
