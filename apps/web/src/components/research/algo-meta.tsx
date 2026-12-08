import { ShieldAlert, ShieldCheck, ShieldHalf, type LucideIcon } from "lucide-react";
import { StatusPill, type StatusTone } from "@/components/lz";
import type { AlgorithmCategory, QuantumStatus } from "@/lib/api/types";

export const CATEGORY_LABEL: Record<AlgorithmCategory, string> = {
  kem: "KEM",
  signature: "Signature",
  key_agreement: "Key agreement",
  symmetric: "Symmetric",
  kdf: "KDF",
};

/** Explorer filter chips. Hash functions are offered even though the API category enum may not list them yet. */
export const CATEGORY_FILTERS: { id: string; label: string }[] = [
  { id: "kem", label: "KEM" },
  { id: "signature", label: "Signature" },
  { id: "key_agreement", label: "Key agreement" },
  { id: "symmetric", label: "Symmetric" },
  { id: "hash", label: "Hash" },
  { id: "kdf", label: "KDF" },
];

export function categoryLabel(category: string): string {
  return (CATEGORY_LABEL as Record<string, string>)[category] ?? (category === "hash" ? "Hash" : category);
}

export const STATUS_META: Record<QuantumStatus, { label: string; tone: StatusTone; icon: LucideIcon; hint: string }> = {
  quantum_resistant: {
    label: "Quantum-resistant",
    tone: "success",
    icon: ShieldCheck,
    hint: "Designed to resist known quantum attacks.",
  },
  quantum_vulnerable: {
    label: "Quantum-vulnerable",
    tone: "danger",
    icon: ShieldAlert,
    hint: "Broken by a large enough quantum computer running Shor's algorithm.",
  },
  reduced_margin: {
    label: "Reduced margin",
    tone: "warning",
    icon: ShieldHalf,
    hint: "Still usable, but Grover's algorithm lowers the security margin.",
  },
};

export const STATUS_ORDER: QuantumStatus[] = ["quantum_resistant", "quantum_vulnerable", "reduced_margin"];

export function QuantumStatusPill({ status }: { status: QuantumStatus }) {
  const m = STATUS_META[status];
  if (!m) return null;
  return (
    <StatusPill tone={m.tone} icon={m.icon}>
      {m.label}
    </StatusPill>
  );
}

/** Match a free-text migration alternative ("ML-KEM-768") to an explorer entry. */
export function findAlgorithm<T extends { id: string; name: string }>(list: T[], text: string): T | undefined {
  const norm = (s: string) => s.toLowerCase().replace(/[^a-z0-9]/g, "");
  const t = norm(text);
  return list.find((a) => norm(a.id) === t || norm(a.name) === t);
}
