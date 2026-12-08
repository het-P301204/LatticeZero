import type {
  BenchmarkCategory,
  BenchmarkOperation,
  BenchmarkResult,
  BenchmarkSize,
  BenchmarkReferenceSize,
  CapabilityAlgorithm,
} from "@/lib/api/types";

export const CATEGORY_OPTIONS: { id: BenchmarkCategory; label: string; description: string }[] = [
  { id: "kem", label: "KEM", description: "Key generation, encapsulation and decapsulation." },
  { id: "key_agreement", label: "Key agreement", description: "Classical X25519 and ECDH baselines." },
  { id: "signature", label: "Signatures", description: "Key generation, signing and verification." },
  { id: "symmetric", label: "Symmetric AEAD", description: "Authenticated encryption throughput." },
  { id: "tls", label: "TLS handshakes", description: "Classical and hybrid handshakes against the lab." },
];

export const TLS_PROFILES: { id: string; label: string; description: string }[] = [
  { id: "classical", label: "classical", description: "X25519 only" },
  { id: "hybrid", label: "hybrid", description: "X25519MLKEM768 offered first" },
];

export const PAYLOAD_PRESETS = [
  { bytes: 16, label: "16 B" },
  { bytes: 1024, label: "1 KiB" },
  { bytes: 65536, label: "64 KiB" },
  { bytes: 1048576, label: "1 MiB" },
  { bytes: 16777216, label: "16 MiB" },
] as const;

export const PAYLOAD_MIN = 16;
export const PAYLOAD_MAX = 16 * 1024 * 1024;

/** SLH-DSA "s" (small signature) variants sign slowly. */
export function isSlowVariant(id: string): boolean {
  return /^SLH-DSA-.*-\d+s$/.test(id);
}

/** Post-quantum or hybrid (violet family) versus classical (cyan/slate family). */
export function isPqc(id: string): boolean {
  return /^(ML-KEM|ML-DSA|SLH-DSA)/.test(id) || id === "hybrid" || /MLKEM/.test(id);
}

export function takesPayload(category: BenchmarkCategory): boolean {
  return category === "signature" || category === "symmetric";
}

export interface AlgorithmChoice {
  id: string;
  group: "Post-quantum" | "Classical";
  available: boolean;
  slow: boolean;
  description?: string;
}

/** Algorithms offered for a category. Availability comes from `/capabilities`; TLS uses the lab client profiles. */
export function algorithmsFor(category: BenchmarkCategory, caps: CapabilityAlgorithm[] | undefined): AlgorithmChoice[] {
  if (category === "tls") {
    return TLS_PROFILES.map((p) => ({
      id: p.id,
      group: isPqc(p.id) ? "Post-quantum" : "Classical",
      available: true,
      slow: false,
      description: p.description,
    }));
  }
  return (caps ?? [])
    .filter((a) => a.category === category)
    .map((a) => ({
      id: a.id,
      group: isPqc(a.id) ? ("Post-quantum" as const) : ("Classical" as const),
      available: a.available,
      slow: isSlowVariant(a.id),
      description: a.standard,
    }));
}

/** Sensible starting selection: the NIST default parameter set plus one classical baseline where one exists. */
export function defaultSelection(category: BenchmarkCategory, choices: AlgorithmChoice[]): string[] {
  const preferred: Record<BenchmarkCategory, string[]> = {
    kem: ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
    key_agreement: ["X25519", "ECDH-P256"],
    signature: ["ML-DSA-65", "Ed25519", "ECDSA-P256"],
    symmetric: ["AES-128-GCM", "AES-256-GCM", "ChaCha20-Poly1305"],
    tls: ["classical", "hybrid"],
  };
  const ok = new Set(choices.filter((c) => c.available).map((c) => c.id));
  return preferred[category].filter((id) => ok.has(id));
}

export function clamp(n: number, lo: number, hi: number): number {
  return Math.min(hi, Math.max(lo, n));
}

/** Linear-interpolated quantile of an unsorted sample (q in 0..1). */
export function quantile(samples: number[], q: number): number {
  if (samples.length === 0) return NaN;
  const s = [...samples].sort((a, b) => a - b);
  const pos = (s.length - 1) * q;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  return s[lo] + (s[hi] - s[lo]) * (pos - lo);
}

/** Quartiles for the distribution view. Computed from the returned samples; min/max come from `stats`. */
export function quartiles(samples: number[]): { q1: number; median: number; q3: number } {
  return { q1: quantile(samples, 0.25), median: quantile(samples, 0.5), q3: quantile(samples, 0.75) };
}

export const OPERATION_LABEL: Record<BenchmarkOperation, string> = {
  keygen: "Key generation",
  encapsulate: "Encapsulate",
  decapsulate: "Decapsulate",
  sign: "Sign",
  verify: "Verify",
  encrypt: "Encrypt",
  decrypt: "Decrypt",
  derive: "Derive",
  handshake: "Handshake",
};

/** Distinct operations present in the results, in first-seen order. */
export function operationsOf(results: BenchmarkResult[]): BenchmarkOperation[] {
  const seen: BenchmarkOperation[] = [];
  for (const r of results) if (!seen.includes(r.operation)) seen.push(r.operation);
  return seen;
}

export function resultsFor(results: BenchmarkResult[], op: BenchmarkOperation): BenchmarkResult[] {
  return results.filter((r) => r.operation === op);
}

export type SizeMetric = "public_key" | "private_key" | "payload";

export const SIZE_METRIC_LABEL: Record<SizeMetric, string> = {
  public_key: "Public key",
  private_key: "Private key",
  payload: "Ciphertext or signature",
};

export interface SizeRow {
  algorithm: string;
  measured: number | null;
  reference: number | null;
}

/** Measured sizes paired with the reference sizes for one metric. Nothing is invented: absent values stay null. */
export function sizeRows(sizes: BenchmarkSize[], refs: BenchmarkReferenceSize[], metric: SizeMetric): SizeRow[] {
  const pick = (s: { public_key: number; private_key: number; ciphertext: number | null; signature: number | null }) =>
    metric === "payload" ? (s.ciphertext ?? s.signature ?? null) : s[metric];
  const names = Array.from(new Set([...sizes.map((s) => s.algorithm), ...refs.map((r) => r.algorithm)]));
  return names
    .map((algorithm) => {
      const m = sizes.find((s) => s.algorithm === algorithm);
      const r = refs.find((x) => x.algorithm === algorithm);
      return { algorithm, measured: m ? pick(m) : null, reference: r ? pick(r) : null };
    })
    .filter((row) => row.measured !== null || row.reference !== null);
}

/** One-line description of the run configuration for the past-runs list and summaries. */
export function describeConfig(config: { iterations?: number; warmup?: number; payload_bytes?: number } | undefined): string {
  if (!config) return "";
  const parts: string[] = [];
  if (config.iterations !== undefined) parts.push(`${config.iterations} iterations`);
  if (config.warmup !== undefined) parts.push(`${config.warmup} warm-up`);
  return parts.join(", ");
}
