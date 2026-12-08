import type { StatusTone } from "@/components/lz/badges";
import type { BandId, PqcStatus, Priority, ScanSummary } from "@/lib/api/types";

export interface PqcStatusInfo {
  /** Short label for pills and table cells. */
  short: string;
  /** Full sentence for headlines. */
  headline: string;
  tone: StatusTone;
  /** One sentence of what this does and does not mean. */
  detail: string;
}

export const PQC_STATUS: Record<PqcStatus, PqcStatusInfo> = {
  hybrid_confirmed: {
    short: "Hybrid confirmed",
    headline: "Hybrid post-quantum key exchange negotiated",
    tone: "success",
    detail:
      "A hybrid group (classical plus ML-KEM) was negotiated with the tested client. This covers key exchange only; the certificate and signatures are assessed separately.",
  },
  classical_only: {
    short: "Classical only",
    headline: "Only classical key exchange observed",
    tone: "warning",
    detail:
      "The server did not negotiate a hybrid group in any probe. Traffic recorded today is protected by classical key exchange only.",
  },
  hybrid_not_negotiated: {
    short: "Hybrid not negotiated",
    headline: "Hybrid key exchange not negotiated under tested conditions",
    tone: "warning",
    detail:
      "Hybrid groups were offered but a classical group was selected. Other clients, networks or edge nodes may behave differently.",
  },
  connection_failed: {
    short: "Connection failed",
    headline: "The scanner could not complete a TLS connection",
    tone: "danger",
    detail:
      "No handshake succeeded, so nothing can be said about key exchange. Check that the target is reachable over HTTPS.",
  },
  inconclusive: {
    short: "Inconclusive",
    headline: "The probes gave conflicting or incomplete results",
    tone: "neutral",
    detail: "Some probes failed or disagreed. Treat the findings as partial and run the scan again.",
  },
  unsupported_test: {
    short: "Test not supported",
    headline: "This engine cannot run the hybrid key exchange test",
    tone: "neutral",
    detail: "The local OpenSSL build does not offer the groups needed to test hybrid key exchange.",
  },
};

export function pqcInfo(status: PqcStatus | null | undefined): PqcStatusInfo | null {
  return status ? (PQC_STATUS[status] ?? null) : null;
}

export interface BandInfo {
  id: BandId;
  label: string;
  /** Inclusive lower and upper bound. */
  range: [number, number];
}

/** The five readiness bands from docs/API.md. Used for the scale; the API's own band is shown as the result. */
export const BANDS: BandInfo[] = [
  { id: "early_stage", label: "Early-stage", range: [0, 24] },
  { id: "developing", label: "Developing", range: [25, 49] },
  { id: "transitioning", label: "Transitioning", range: [50, 74] },
  { id: "advanced_transition", label: "Advanced transition", range: [75, 89] },
  { id: "high_observed_readiness", label: "High observed readiness", range: [90, 100] },
];

export function bandLabel(id: BandId | null | undefined): string | null {
  return BANDS.find((b) => b.id === id)?.label ?? null;
}

export const PRIORITIES: Priority[] = ["critical", "high", "medium", "low"];

export const SCAN_STATUS_TEXT = {
  queued: "Queued",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
} as const;

export function isActiveStatus(status: string): boolean {
  return status === "queued" || status === "running";
}

export type SortKey = "target" | "status" | "pqc_status" | "score" | "coverage" | "created_at";

/** Client-side search and sort over a loaded page of scans. Empty values always sort last. */
export function filterAndSortScans(
  items: ScanSummary[],
  query: string,
  key: SortKey,
  dir: "asc" | "desc",
): ScanSummary[] {
  const q = query.trim().toLowerCase();
  const filtered = q
    ? items.filter((s) =>
        [s.target, s.host, s.status, s.pqc_status ?? "", s.pqc_status ? PQC_STATUS[s.pqc_status]?.short : "", bandLabel(s.band) ?? ""]
          .join(" ")
          .toLowerCase()
          .includes(q),
      )
    : items.slice();
  const sign = dir === "asc" ? 1 : -1;
  return filtered.sort((a, b) => {
    const av = a[key];
    const bv = b[key];
    if (av === bv) return 0;
    if (av === null || av === undefined) return 1;
    if (bv === null || bv === undefined) return -1;
    return (av < bv ? -1 : 1) * sign;
  });
}

/** Seconds as `"12 s"` or `"1 min 05 s"`. */
export function formatElapsed(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s} s`;
  return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, "0")} s`;
}

/** `https://example.com/path` or `example.com` to the bare host label for filenames. */
export function fileSafe(value: string): string {
  return value.replace(/^https?:\/\//, "").replace(/[^a-zA-Z0-9.-]+/g, "_").replace(/^_+|_+$/g, "") || "scan";
}
