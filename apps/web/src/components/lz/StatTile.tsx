import type { LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { CountUp, type CountFormat } from "./CountUp";

interface StatTileProps {
  /** What the number measures, in plain words. */
  label: string;
  /** Number (counted up once) or preformatted text such as "—". `null` renders an em dash. */
  value: number | string | null;
  /** Formatter for numeric values: `"int"` (default), `"ms"`, `"bytes"`, `"percent"` or a function (client components only). */
  format?: CountFormat;
  /** Optional unit shown small after the value (for example "/100"). */
  unit?: string;
  /** Change against a previous period. Text is always shown, not colour alone. */
  delta?: { text: string; tone?: "up" | "down" | "flat" };
  icon?: LucideIcon;
  /** Extra line below the label. */
  hint?: ReactNode;
  className?: string;
}

const DELTA_TONE = { up: "text-success", down: "text-danger", flat: "text-muted-foreground" } as const;

/** Single statistic: value with one-time count-up, label, optional delta. */
export function StatTile({ label, value, format, unit, delta, icon: Icon, hint, className }: StatTileProps) {
  return (
    <div className={cn("rounded-2xl border bg-surface p-5", className)}>
      <div className="flex items-start justify-between gap-3">
        <p className="text-sm text-muted-foreground">{label}</p>
        {Icon ? <Icon className="size-[18px] text-muted-foreground" aria-hidden /> : null}
      </div>
      <p className="mt-2 flex items-baseline gap-1 font-display text-[2rem] leading-none font-semibold tracking-[-0.02em] tabular">
        {typeof value === "number" ? <CountUp value={value} format={format} /> : <span>{value ?? "—"}</span>}
        {unit ? <span className="text-base font-medium text-muted-foreground">{unit}</span> : null}
      </p>
      {delta ? <p className={cn("mt-2 text-sm", DELTA_TONE[delta.tone ?? "flat"])}>{delta.text}</p> : null}
      {hint ? <p className="mt-2 text-sm text-muted-foreground">{hint}</p> : null}
    </div>
  );
}
