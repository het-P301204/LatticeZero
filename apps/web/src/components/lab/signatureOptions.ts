import type { AlgorithmOption } from "@/components/lz/AlgorithmSelect";
import type { SignatureAlgorithm } from "@/lib/api/types";

const PQ = "Post-quantum";
const CLASSICAL = "Classical (broken by a large quantum computer)";

const slh = (family: "SHA2" | "SHAKE", level: "128" | "192" | "256", variant: "s" | "f"): AlgorithmOption<SignatureAlgorithm> => ({
  value: `SLH-DSA-${family}-${level}${variant}` as SignatureAlgorithm,
  group: PQ,
  description:
    variant === "s"
      ? "FIPS 205. s = small signature, slow signing."
      : "FIPS 205. f = fast signing, larger signature.",
});

export const SIGNATURE_OPTIONS: AlgorithmOption<SignatureAlgorithm>[] = [
  { value: "ML-DSA-44", group: PQ, description: "FIPS 204, security category 2. Lattice-based." },
  { value: "ML-DSA-65", group: PQ, description: "FIPS 204, security category 3. The default." },
  { value: "ML-DSA-87", group: PQ, description: "FIPS 204, security category 5." },
  ...(["SHA2", "SHAKE"] as const).flatMap((fam) =>
    (["128", "192", "256"] as const).flatMap((lvl) => [slh(fam, lvl, "s"), slh(fam, lvl, "f")]),
  ),
  { value: "RSA-PSS-3072", group: CLASSICAL, description: "RSA with PSS padding. Large keys, quantum-vulnerable." },
  { value: "ECDSA-P256", group: CLASSICAL, description: "Elliptic curve P-256. Quantum-vulnerable." },
  { value: "Ed25519", group: CLASSICAL, description: "Curve25519 EdDSA. Quantum-vulnerable." },
];

export const DEFAULT_COMPARE: SignatureAlgorithm[] = [
  "ML-DSA-44",
  "ML-DSA-65",
  "ML-DSA-87",
  "SLH-DSA-SHA2-128s",
  "SLH-DSA-SHA2-128f",
  "RSA-PSS-3072",
  "ECDSA-P256",
  "Ed25519",
];

export function isPqc(algorithm: string): boolean {
  return algorithm.startsWith("ML-DSA") || algorithm.startsWith("SLH-DSA");
}
