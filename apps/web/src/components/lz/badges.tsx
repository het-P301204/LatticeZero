import {
  CircleAlert,
  CircleCheck,
  CircleDot,
  CircleX,
  Info,
  LoaderCircle,
  Ruler,
  ShieldAlert,
  SignalHigh,
  SignalLow,
  SignalMedium,
  Timer,
  TriangleAlert,
  type LucideIcon,
} from "lucide-react";
import type { ReactNode } from "react";
import { formatBytes, formatMs } from "@/lib/format";
import type { Confidence, Severity } from "@/lib/api/types";
import { cn } from "@/lib/utils";

const chip =
  "inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium whitespace-nowrap";

interface MeasureBadgeProps {
  /** Short label before the value (for example `keygen`). */
  label?: string;
  className?: string;
}

/**
 * Real measured duration, mono and tabular: `0.142 ms` (3 significant digits).
 * Only pass values returned by the engine.
 */
export function TimingBadge({ ms, label, className }: MeasureBadgeProps & { ms: number | null | undefined }) {
  return (
    <span
      className={cn(chip, "border-border bg-surface-2 font-mono tabular text-muted-foreground", className)}
      title="Measured around the real operation"
    >
      <Timer className="size-3.5 shrink-0" aria-hidden />
      {label ? <span className="font-sans">{label}</span> : null}
      <span className="text-foreground">{formatMs(ms)}</span>
    </span>
  );
}

/** Byte size, mono and tabular: `1,088 B`. */
export function SizeBadge({ bytes, label, className }: MeasureBadgeProps & { bytes: number | null | undefined }) {
  return (
    <span className={cn(chip, "border-border bg-surface-2 font-mono tabular text-muted-foreground", className)}>
      <Ruler className="size-3.5 shrink-0" aria-hidden />
      {label ? <span className="font-sans">{label}</span> : null}
      <span className="text-foreground">{formatBytes(bytes)}</span>
    </span>
  );
}

const SEVERITY: Record<Severity, { label: string; icon: LucideIcon; className: string }> = {
  critical: { label: "Critical", icon: ShieldAlert, className: "border-danger/40 bg-danger/12 text-danger" },
  high: { label: "High", icon: TriangleAlert, className: "border-danger/30 bg-danger/8 text-danger/85" },
  medium: { label: "Medium", icon: CircleAlert, className: "border-warning/40 bg-warning/12 text-warning" },
  low: { label: "Low", icon: Info, className: "border-accent/40 bg-accent/10 text-accent" },
  info: { label: "Info", icon: CircleDot, className: "border-border bg-muted text-muted-foreground" },
};

/** Finding severity. Always icon plus text, never colour alone. */
export function SeverityBadge({ severity, className }: { severity: Severity; className?: string }) {
  const s = SEVERITY[severity];
  const Icon = s.icon;
  return (
    <span className={cn(chip, s.className, className)}>
      <Icon className="size-3.5 shrink-0" aria-hidden />
      {s.label}
    </span>
  );
}

export type StatusTone = "success" | "warning" | "danger" | "info" | "neutral" | "primary" | "pending";

const TONES: Record<StatusTone, { icon: LucideIcon; className: string }> = {
  success: { icon: CircleCheck, className: "border-success/40 bg-success/12 text-success" },
  warning: { icon: TriangleAlert, className: "border-warning/40 bg-warning/12 text-warning" },
  danger: { icon: CircleX, className: "border-danger/40 bg-danger/12 text-danger" },
  info: { icon: Info, className: "border-accent/40 bg-accent/10 text-accent" },
  neutral: { icon: CircleDot, className: "border-border bg-muted text-muted-foreground" },
  primary: { icon: CircleDot, className: "border-primary/40 bg-primary/12 text-primary-text" },
  pending: { icon: LoaderCircle, className: "border-border bg-muted text-muted-foreground" },
};

interface StatusPillProps {
  tone: StatusTone;
  /** Visible text. Required: status is never conveyed by colour or icon alone. */
  children: ReactNode;
  /** Override the default icon for the tone. */
  icon?: LucideIcon;
  className?: string;
}

/** Rounded status chip (verified, partial, failed, running...). */
export function StatusPill({ tone, children, icon, className }: StatusPillProps) {
  const t = TONES[tone];
  const Icon = icon ?? t.icon;
  return (
    <span className={cn(chip, t.className, className)}>
      <Icon className={cn("size-3.5 shrink-0", tone === "pending" && "animate-spin")} aria-hidden />
      {children}
    </span>
  );
}

const CONFIDENCE: Record<Confidence, { label: string; icon: LucideIcon }> = {
  high: { label: "High confidence", icon: SignalHigh },
  medium: { label: "Medium confidence", icon: SignalMedium },
  low: { label: "Low confidence", icon: SignalLow },
};

/** How sure the scanner is about a finding or category. */
export function ConfidenceBadge({ confidence, className }: { confidence: Confidence; className?: string }) {
  const c = CONFIDENCE[confidence];
  const Icon = c.icon;
  return (
    <span className={cn(chip, "border-border bg-surface-2 text-muted-foreground", className)}>
      <Icon className="size-3.5 shrink-0" aria-hidden />
      {c.label}
    </span>
  );
}
