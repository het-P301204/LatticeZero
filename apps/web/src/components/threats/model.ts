/**
 * Educational Mosca-model calculator (X + Y > Z). Pure functions, no I/O.
 *
 * X = years the data must stay confidential, Y = years your migration takes,
 * Z = YOUR hypothetical years until a cryptographically relevant quantum computer (CRQC).
 * Z is an assumption chosen by the user, never a forecast.
 */

export type AlgorithmId = "RSA-2048" | "ECDH-P256" | "X25519" | "ML-KEM-768" | "X25519MLKEM768" | "AES-128" | "AES-256";
export type Sensitivity = "low" | "moderate" | "high" | "critical";
export type Urgency = "low" | "moderate" | "high" | "act-now";
/** How a CRQC affects the algorithm. */
export type QuantumEffect = "shor-broken" | "grover-reduced" | "grover-margin" | "not-known-vulnerable" | "hybrid";

export interface AlgorithmInfo {
  id: AlgorithmId;
  label: string;
  role: string;
  effect: QuantumEffect;
  summary: string;
  detail: string;
}

export const ALGORITHMS: Record<AlgorithmId, AlgorithmInfo> = {
  "RSA-2048": {
    id: "RSA-2048",
    label: "RSA-2048",
    role: "Key transport and signatures",
    effect: "shor-broken",
    summary: "Vulnerable to Shor's algorithm",
    detail:
      "RSA relies on factoring. Shor's algorithm factors in polynomial time on a CRQC, so increasing the key size does not restore security in a practical way. Traffic recorded today under RSA key exchange could be decrypted if such a machine appears.",
  },
  "ECDH-P256": {
    id: "ECDH-P256",
    label: "ECDH P-256",
    role: "Key exchange",
    effect: "shor-broken",
    summary: "Vulnerable to Shor's algorithm",
    detail:
      "Elliptic-curve Diffie–Hellman relies on the elliptic-curve discrete logarithm problem, which Shor's algorithm solves on a CRQC. Recorded handshakes are the exposure.",
  },
  X25519: {
    id: "X25519",
    label: "X25519",
    role: "Key exchange",
    effect: "shor-broken",
    summary: "Vulnerable to Shor's algorithm",
    detail:
      "X25519 is a fast, well-regarded classical key exchange, and it is also an elliptic-curve scheme, so Shor's algorithm breaks it on a CRQC. It remains sound against classical attackers.",
  },
  "ML-KEM-768": {
    id: "ML-KEM-768",
    label: "ML-KEM-768",
    role: "Key encapsulation (FIPS 203)",
    effect: "not-known-vulnerable",
    summary: "Not known to be vulnerable to Shor",
    detail:
      "ML-KEM is based on Module-LWE, for which no efficient quantum algorithm is known. That is a statement about current knowledge, not a proof. It is newer than RSA and ECC, so many deployments pair it with a classical scheme (hybrid) while confidence builds.",
  },
  X25519MLKEM768: {
    id: "X25519MLKEM768",
    label: "Hybrid X25519MLKEM768",
    role: "Hybrid key exchange (TLS)",
    effect: "hybrid",
    summary: "Protected as long as ML-KEM holds",
    detail:
      "The session secret combines an X25519 secret and an ML-KEM-768 secret. A CRQC breaks the X25519 part but not, as far as is known, the ML-KEM part. If ML-KEM were found weak, X25519 would still protect against classical attackers. Authentication (certificates) is separate and not covered.",
  },
  "AES-128": {
    id: "AES-128",
    label: "AES-128",
    role: "Symmetric encryption",
    effect: "grover-reduced",
    summary: "Grover gives at most a quadratic speed-up",
    detail:
      "Grover's algorithm searches a key space in about the square root of the classical steps, so AES-128 drops from 128 to roughly 64 bits in an idealised count. Grover iterations are inherently serial and need very deep error-corrected circuits, so real-world cost is far above the idealised figure, but AES-256 is the more comfortable choice for long-lived data.",
  },
  "AES-256": {
    id: "AES-256",
    label: "AES-256",
    role: "Symmetric encryption",
    effect: "grover-margin",
    summary: "Large margin against Grover",
    detail:
      "Even with Grover's quadratic speed-up, AES-256 keeps roughly 128 bits of idealised security, and practical overheads push the real cost higher. Symmetric encryption does not need replacing for the quantum threat the way RSA and ECC do. The key exchange that delivered the key is the weak point.",
  },
};

export const ALGORITHM_IDS = Object.keys(ALGORITHMS) as AlgorithmId[];

export const SENSITIVITIES: { id: Sensitivity; label: string; hint: string }[] = [
  { id: "low", label: "Low", hint: "Short-lived or public-ish data" },
  { id: "moderate", label: "Moderate", hint: "Business data with a normal retention period" },
  { id: "high", label: "High", hint: "Personal, financial or health data" },
  { id: "critical", label: "Critical", hint: "Long-lived secrets, state or safety-critical data" },
];

export interface MoscaInput {
  /** Years the data must remain confidential. */
  x: number;
  /** Years the migration takes. */
  y: number;
  /** Hypothetical years until a CRQC exists. The user's assumption. */
  z: number;
  algorithm: AlgorithmId;
  sensitivity: Sensitivity;
}

export interface MoscaResult {
  /** X + Y */
  required: number;
  /** Years of data still inside the window after the hypothetical CRQC arrives: max(0, X + Y - Z). */
  exposureYears: number;
  /** Z - (X + Y); negative when exposed. */
  marginYears: number;
  exposed: boolean;
  /** Whether a CRQC changes the picture for this algorithm at all. */
  quantumRelevant: boolean;
  urgency: Urgency;
  /** The rule that produced the urgency, in words. */
  reason: string;
}

/** Margin (years) under which a not-yet-exposed case still counts as thin, per sensitivity. */
export const THIN_MARGIN: Record<Sensitivity, number> = { low: 1, moderate: 2, high: 3, critical: 5 };
/** Exposure (years) from which the case becomes "Act now", per sensitivity. */
export const SEVERE_EXPOSURE: Record<Sensitivity, number> = { low: 5, moderate: 3, high: 2, critical: 1 };

export const URGENCY_LABEL: Record<Urgency, string> = { low: "Low", moderate: "Moderate", high: "High", "act-now": "Act now" };
export const URGENCY_ORDER: Urgency[] = ["low", "moderate", "high", "act-now"];

/** The rules, in the order they are applied, as shown to the user. */
export const URGENCY_RULES: string[] = [
  "Exposure window = max(0, X + Y − Z): years of data that would still need protection after your assumed CRQC date.",
  "Algorithms Shor's algorithm breaks (RSA, ECDH, X25519): no exposure and a margin at or above the sensitivity threshold gives Low; a thinner margin gives Moderate.",
  "Those same algorithms with an exposure window: High, or Act now once the window reaches the sensitivity threshold.",
  "Margin thresholds by sensitivity (low, moderate, high, critical): 1, 2, 3, 5 years. Act-now exposure thresholds: 5, 3, 2, 1 years.",
  "AES-128 (Grover, quadratic speed-up only): capped at Moderate, and only when X + Y exceeds Z for High or Critical data. AES-256, ML-KEM-768 and the hybrid group stay Low.",
  "None of this predicts when a CRQC will exist. Z is your assumption; change it and the result changes.",
];

export function computeMosca(input: MoscaInput): MoscaResult {
  const { algorithm, sensitivity } = input;
  const x = Math.max(0, input.x);
  const y = Math.max(0, input.y);
  const z = Math.max(0, input.z);
  const required = x + y;
  const marginYears = z - required;
  const exposed = required > z;
  const exposureYears = Math.max(0, required - z);
  const effect = ALGORITHMS[algorithm].effect;
  const base = { required, exposureYears, marginYears, exposed };

  if (effect === "shor-broken") {
    if (exposed) {
      const severe = exposureYears >= SEVERE_EXPOSURE[sensitivity];
      return {
        ...base,
        quantumRelevant: true,
        urgency: severe ? "act-now" : "high",
        reason: severe
          ? `X + Y exceeds Z by ${exposureYears} years, which reaches the ${SEVERE_EXPOSURE[sensitivity]}-year threshold for ${sensitivity} data.`
          : `X + Y exceeds Z by ${exposureYears} years, below the ${SEVERE_EXPOSURE[sensitivity]}-year act-now threshold for ${sensitivity} data.`,
      };
    }
    const thin = marginYears < THIN_MARGIN[sensitivity];
    return {
      ...base,
      quantumRelevant: true,
      urgency: thin ? "moderate" : "low",
      reason: thin
        ? `No exposure, but the margin of ${marginYears} years is under the ${THIN_MARGIN[sensitivity]}-year threshold for ${sensitivity} data.`
        : `No exposure and a margin of ${marginYears} years meets the ${THIN_MARGIN[sensitivity]}-year threshold for ${sensitivity} data.`,
    };
  }

  if (effect === "grover-reduced") {
    const sensitive = sensitivity === "high" || sensitivity === "critical";
    const moderate = exposed && sensitive;
    return {
      ...base,
      quantumRelevant: true,
      urgency: moderate ? "moderate" : "low",
      reason: moderate
        ? "Grover only gives a quadratic speed-up, so this is capped at Moderate: consider AES-256 for long-lived, sensitive data."
        : "Grover only gives a quadratic speed-up; with this data and timeline there is no strong reason to act urgently.",
    };
  }

  return {
    ...base,
    quantumRelevant: false,
    urgency: "low",
    reason:
      effect === "hybrid"
        ? "The hybrid group stays secure while ML-KEM holds, so a CRQC alone does not expose the session."
        : effect === "grover-margin"
          ? "Grover leaves AES-256 a large margin."
          : "No quantum algorithm is known that breaks this scheme.",
  };
}

export interface TimelinePoint {
  id: "today" | "migration" | "required" | "crqc";
  label: string;
  years: number;
  /** 0..1 along the axis. */
  at: number;
}

export interface TimelineLayout {
  axisMax: number;
  points: TimelinePoint[];
  /** Exposure window as fractions of the axis, or null when there is none. */
  exposure: { from: number; to: number } | null;
}

/** Positions for the animated timeline. The axis always ends a little past the last point. */
export function timelineLayout(input: Pick<MoscaInput, "x" | "y" | "z">): TimelineLayout {
  const { x, y, z } = input;
  const required = x + y;
  const axisMax = Math.max(10, Math.ceil(Math.max(required, z, y) * 1.1));
  const f = (n: number) => Math.min(1, Math.max(0, n / axisMax));
  const points: TimelinePoint[] = [
    { id: "today", label: "Today", years: 0, at: 0 },
    { id: "migration", label: "Migration complete", years: y, at: f(y) },
    { id: "required", label: "Data must stay confidential until", years: required, at: f(required) },
    { id: "crqc", label: "Hypothetical CRQC (your assumption)", years: z, at: f(z) },
  ];
  return { axisMax, points, exposure: required > z ? { from: f(z), to: f(required) } : null };
}

/** Calendar year for a number of years from `now`. */
export function yearAt(now: number, years: number): number {
  return now + years;
}
