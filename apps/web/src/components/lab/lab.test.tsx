import { act, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import type { ReactNode } from "react";
import { ApiError } from "@/lib/api/client";
import type { FileInspectResponse, TLSObservation } from "@/lib/api/types";
import { LabKeysProvider, useLabKeys } from "@/lib/lab-keys";
import { byteMapSegments } from "./ByteMap";
import { describeError, ErrorNote } from "./errors";
import { MatchIndicator } from "./KemOnlyPanel";
import { inspectPem } from "./pem";
import { TlsObservationPanel } from "./TlsObservationPanel";
import { SegmentStrip, TracePanel } from "./ui";

describe("describeError", () => {
  it("adds a retry hint for rate limiting", () => {
    const info = describeError(new ApiError(429, "rate_limited", "Too many", { retryAfter: 12 }));
    expect(info.hint).toContain("12 seconds");
  });
  it("renders message, hint and code in an alert", () => {
    render(<ErrorNote error={new ApiError(400, "invalid_key", "Key could not be parsed")} />);
    const alert = screen.getByRole("alert");
    expect(within(alert).getByText("Key could not be parsed")).toBeInTheDocument();
    expect(within(alert).getByText(/BEGIN and END lines/)).toBeInTheDocument();
    expect(within(alert).getByText(/invalid_key/)).toBeInTheDocument();
  });
});

describe("inspectPem", () => {
  it("reports unknown for non-PEM input", async () => {
    expect(await inspectPem("hello")).toEqual({ kind: "unknown", algorithm: null, fingerprint: null });
  });
  it("detects the ML-KEM-768 OID in a public key", async () => {
    const der = new Uint8Array(24 + 1184);
    der.set([0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02], 8);
    const pem = `-----BEGIN PUBLIC KEY-----\n${btoa(String.fromCharCode(...der))}\n-----END PUBLIC KEY-----`;
    const info = await inspectPem(pem);
    expect(info.kind).toBe("public");
    expect(info.algorithm).toBe("ML-KEM-768");
  });
});

describe("SegmentStrip", () => {
  const segments = [
    { id: "a", label: "KEM ciphertext", bytes: 1088, description: "Recomputes the secret." },
    { id: "b", label: "Nonce", bytes: 12, description: "Unique per message." },
  ];
  it("lists every segment with its size and explains it on focus", async () => {
    render(<SegmentStrip segments={segments} ariaLabel="Package breakdown" />);
    expect(screen.getByText("1,088 B")).toBeInTheDocument();
    expect(screen.getByText("12 B")).toBeInTheDocument();
    await act(async () => screen.getByRole("button", { name: /Nonce, 12 B/ }).focus());
    expect(screen.getByText("Unique per message.")).toBeInTheDocument();
  });
});

describe("TracePanel", () => {
  it("shows an empty hint, then reveals entries one after another", async () => {
    const { rerender } = render(<TracePanel entries={[]} emptyText="Nothing yet" />);
    expect(screen.getByText("Nothing yet")).toBeInTheDocument();
    rerender(
      <TracePanel
        entries={[
          { id: "1", title: "Encapsulate", timingMs: 0.12 },
          { id: "2", title: "Derive key", timingMs: 0.03 },
        ]}
      />,
    );
    expect(await screen.findByText("Encapsulate")).toBeInTheDocument();
    expect(await screen.findByText("Derive key")).toBeInTheDocument();
    expect(screen.getByText("0.120 ms")).toBeInTheDocument();
  });
});

describe("MatchIndicator", () => {
  it("says match and mismatch in words", () => {
    const { rerender } = render(<MatchIndicator sender="abc123" recipient="abc123" />);
    expect(screen.getByText(/Fingerprints match/)).toBeInTheDocument();
    rerender(<MatchIndicator sender="abc123" recipient="zzz999" />);
    expect(screen.getByText(/Fingerprints differ/)).toBeInTheDocument();
    rerender(<MatchIndicator sender={null} recipient={null} />);
    expect(screen.getByText(/Run both steps/)).toBeInTheDocument();
  });
});

describe("byteMapSegments", () => {
  const info: FileInspectResponse = {
    version: 1,
    algorithm: "ML-KEM-768",
    kdf: "HKDF-SHA-384",
    aead: "AES-256-GCM",
    kem_ciphertext_size: 1088,
    salt_b64: btoa("0".repeat(32)),
    nonce_b64: btoa("0".repeat(12)),
    metadata: { type: "file" },
    payload_size: 500,
    header_size: 1200,
    total_size: 1700,
  };
  it("measures salt, nonce, KEM ciphertext and payload directly and derives the rest", () => {
    const s = Object.fromEntries(byteMapSegments(info).map((x) => [x.id, x]));
    expect(s.salt.bytes).toBe(32);
    expect(s.nonce.bytes).toBe(12);
    expect(s.kem.bytes).toBe(1088);
    expect(s.payload.bytes).toBe(500);
    expect(s.prefix.approx).toBe(true);
    expect(s.prefix.bytes + s.salt.bytes + s.nonce.bytes + s.kem.bytes + s.metadata.bytes).toBe(1200);
  });
});

const observation = (over: Partial<TLSObservation> = {}): TLSObservation => ({
  ok: true,
  error: null,
  error_code: null,
  target: { host: "localhost", ip: "127.0.0.1", port: 8442, sni: "localhost" },
  offered_groups: ["X25519MLKEM768", "X25519"],
  tls_version: "TLSv1.3",
  group: "X25519MLKEM768",
  group_kind: "hybrid_pqc",
  cipher_suite: "TLS_AES_256_GCM_SHA384",
  peer_signature_algorithm: "ecdsa_secp256r1_sha256",
  handshake_ms: 1.62,
  bytes_sent: 1508,
  bytes_received: 1866,
  hello_retry: false,
  certificate: {
    subject: "CN=localhost",
    issuer: "CN=LatticeZero Lab CA",
    serial: "01",
    not_before: "2026-01-01T00:00:00Z",
    not_after: "2027-01-01T00:00:00Z",
    days_remaining: 29,
    public_key_algorithm: "EC",
    public_key_bits: 256,
    curve: "secp256r1",
    signature_algorithm: "ecdsa-with-SHA256",
    san: ["localhost"],
    sha256: "ab",
    is_pqc: false,
  },
  chain: [],
  verification: { trusted: true, code: 0, message: "ok", hostname_match: true },
  measured_at: "2026-12-08T10:00:00Z",
  ...over,
});

describe("TlsObservationPanel", () => {
  it("keeps key exchange and authentication in separate cards", () => {
    render(<TlsObservationPanel observation={observation()} />);
    expect(screen.getByRole("heading", { name: "Key exchange" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Authentication" })).toBeInTheDocument();
    expect(screen.getByText("Hybrid")).toBeInTheDocument();
    expect(screen.getByText("Classical certificate")).toBeInTheDocument();
    expect(screen.getByText(/does not make authentication post-quantum/)).toBeInTheDocument();
  });
  it("explains a failed handshake with the way to start the lab", () => {
    render(<TlsObservationPanel observation={observation({ ok: false, error: "connection refused", error_code: "ECONNREFUSED" })} />);
    expect(screen.getByText("connection refused")).toBeInTheDocument();
    expect(screen.getByText(/services\/tls-lab\/lab.py/)).toBeInTheDocument();
  });
});

describe("LabKeysProvider", () => {
  function Probe() {
    const keys = useLabKeys();
    return (
      <div>
        <button onClick={() => keys.addKey({ kind: "kem", algorithm: "ML-KEM-768", publicKeyPem: "pub", privateKeyPem: "priv", fingerprint: "ff" })}>add</button>
        <button onClick={keys.clear}>clear</button>
        <p data-testid="count">{keys.kemKeys.length}</p>
      </div>
    );
  }
  const wrap = (ui: ReactNode) => render(<LabKeysProvider>{ui}</LabKeysProvider>);

  it("keeps keys in memory only and clears them on request", async () => {
    const user = userEvent.setup();
    wrap(<Probe />);
    await user.click(screen.getByText("add"));
    expect(screen.getByTestId("count")).toHaveTextContent("1");
    expect(JSON.stringify({ ...localStorage })).not.toContain("priv");
    expect(JSON.stringify({ ...sessionStorage })).not.toContain("priv");
    await user.click(screen.getByText("clear"));
    expect(screen.getByTestId("count")).toHaveTextContent("0");
  });
});
