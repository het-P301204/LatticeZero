"use client";

import { motion } from "motion/react";
import { FileUp, LoaderCircle, Eye, EyeOff, Terminal, type LucideIcon } from "lucide-react";
import {
  useCallback,
  useEffect,
  useId,
  useRef,
  useState,
  type ComponentProps,
  type ReactNode,
} from "react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { Inset, Panel } from "@/components/lz/Panel";
import { TraceList, TraceStep, type TraceStatus } from "@/components/lz/Trace";
import { StatusPill } from "@/components/lz/badges";
import { EASE, useReduced } from "@/components/lz/motion";
import { formatBytes } from "@/lib/format";
import type { SessionKey } from "@/lib/lab-keys";
import { cn } from "@/lib/utils";
import { FieldError } from "./errors";
import { inspectPem, type PemInfo } from "./pem";

/* ---------------------------------------------------------------- */
/* Async runner                                                      */
/* ---------------------------------------------------------------- */

export interface RunnerState<T> {
  status: "idle" | "running" | "done" | "error";
  data: T | null;
  error: unknown;
}

/** Tracks one async operation; stale completions (after reset or a newer run) are ignored. */
export function useRunner<T>() {
  const [state, setState] = useState<RunnerState<T>>({ status: "idle", data: null, error: null });
  const seq = useRef(0);

  const run = useCallback(async (fn: () => Promise<T>): Promise<T | undefined> => {
    const id = ++seq.current;
    setState({ status: "running", data: null, error: null });
    try {
      const data = await fn();
      if (id === seq.current) setState({ status: "done", data, error: null });
      return data;
    } catch (error) {
      if (id === seq.current) setState({ status: "error", data: null, error });
      return undefined;
    }
  }, []);

  const reset = useCallback(() => {
    seq.current++;
    setState({ status: "idle", data: null, error: null });
  }, []);

  return { ...state, running: state.status === "running", run, reset };
}

/* ---------------------------------------------------------------- */
/* Small building blocks                                             */
/* ---------------------------------------------------------------- */

interface RunButtonProps extends ComponentProps<typeof Button> {
  loading?: boolean;
  loadingLabel?: string;
}

/** Button with an in-button spinner while its operation runs. */
export function RunButton({ loading, loadingLabel, children, disabled, className, ...rest }: RunButtonProps) {
  return (
    <Button
      type="button"
      size="lg"
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cn("min-h-11", className)}
      {...rest}
    >
      {loading ? <LoaderCircle className="size-4 animate-spin" aria-hidden /> : null}
      {loading && loadingLabel ? loadingLabel : children}
    </Button>
  );
}

/** Two-column definition list for measured values. */
export function Facts({ items, className }: { items: { label: string; value: ReactNode; mono?: boolean }[]; className?: string }) {
  return (
    <dl className={cn("grid grid-cols-[repeat(auto-fit,minmax(9rem,1fr))] gap-x-4 gap-y-3", className)}>
      {items.map((it) => (
        <div key={it.label} className="min-w-0">
          <dt className="text-xs text-muted-foreground">{it.label}</dt>
          <dd className={cn("mt-0.5 truncate text-sm font-medium", it.mono !== false && "font-mono tabular")}>{it.value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** Labelled textarea with error wiring and an optional byte/char counter. */
export function TextField({
  label,
  value,
  onChange,
  error,
  hint,
  rows = 4,
  counter,
  mono,
  placeholder,
  disabled,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  error?: string | null;
  hint?: ReactNode;
  rows?: number;
  counter?: ReactNode;
  mono?: boolean;
  placeholder?: string;
  disabled?: boolean;
}) {
  const id = useId();
  const describedBy = [hint ? `${id}-hint` : null, error ? `${id}-err` : null].filter(Boolean).join(" ") || undefined;
  return (
    <div className="space-y-1.5">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <Label htmlFor={id}>{label}</Label>
        {counter ? <span className="text-xs text-muted-foreground tabular">{counter}</span> : null}
      </div>
      <Textarea
        id={id}
        rows={rows}
        value={value}
        disabled={disabled}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy}
        spellCheck={false}
        className={cn("min-h-24", mono && "font-mono text-xs md:text-xs")}
      />
      {hint ? (
        <p id={`${id}-hint`} className="text-sm text-muted-foreground">
          {hint}
        </p>
      ) : null}
      <FieldError id={`${id}-err`}>{error}</FieldError>
    </div>
  );
}

interface PemFieldProps {
  label: string;
  value: string;
  onChange: (v: string) => void;
  /** What the field expects; a mismatch is flagged. */
  expect: "public" | "private";
  /** Session keys offered in a picker. */
  sessionKeys?: SessionKey[];
  /** Blur private keys until revealed. */
  secret?: boolean;
  error?: string | null;
  hint?: ReactNode;
  /** Called when a key is picked or a file imported, with the detected info if available. */
  onInfo?: (info: PemInfo | null) => void;
}

/**
 * PEM input: paste, import a .pem file, or pick a key generated this session.
 * Shows the detected kind, algorithm and fingerprint. Contents never leave the browser until an operation runs.
 */
export function PemField({ label, value, onChange, expect, sessionKeys = [], secret, error, hint, onInfo }: PemFieldProps) {
  const id = useId();
  const fileRef = useRef<HTMLInputElement>(null);
  const [revealed, setRevealed] = useState(false);
  const [focused, setFocused] = useState(false);
  const [info, setInfo] = useState<{ for: string; info: PemInfo } | null>(null);
  const onInfoRef = useRef(onInfo);
  useEffect(() => {
    onInfoRef.current = onInfo;
  });

  useEffect(() => {
    const text = value.trim();
    if (!text) return;
    let live = true;
    void inspectPem(text).then((i) => {
      if (!live) return;
      setInfo({ for: value, info: i });
      onInfoRef.current?.(i);
    });
    return () => {
      live = false;
    };
  }, [value]);

  const current = info && info.for === value && value.trim() ? info.info : null;
  const mismatch = current && current.kind !== "unknown" && current.kind !== expect;
  const unreadable = current && current.kind === "unknown";
  const describedBy = [hint ? `${id}-hint` : null, `${id}-detect`, error ? `${id}-err` : null].filter(Boolean).join(" ");
  const hide = secret && !revealed && !focused && value.length > 0;
  const keysForSelect = sessionKeys;

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <Label htmlFor={id}>{label}</Label>
        <div className="flex flex-wrap items-center gap-1.5">
          {secret ? (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="min-h-11 sm:min-h-9"
              aria-pressed={revealed}
              onClick={() => setRevealed((r) => !r)}
            >
              {revealed ? <EyeOff className="size-4" aria-hidden /> : <Eye className="size-4" aria-hidden />}
              {revealed ? "Hide" : "Reveal"}
            </Button>
          ) : null}
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="min-h-11 sm:min-h-9"
            onClick={() => fileRef.current?.click()}
          >
            <FileUp className="size-4" aria-hidden />
            Import .pem
          </Button>
          <input
            ref={fileRef}
            type="file"
            accept=".pem,.key,.txt,text/plain"
            className="sr-only"
            tabIndex={-1}
            aria-label={`Import ${label} from a file`}
            onChange={async (e) => {
              const f = e.target.files?.[0];
              e.target.value = "";
              if (f) onChange(await f.text());
            }}
          />
        </div>
      </div>

      {keysForSelect.length > 0 ? (
        <Select
          value=""
          onValueChange={(v) => {
            const k = keysForSelect.find((x) => x.id === v);
            if (k) onChange(expect === "public" ? k.publicKeyPem : k.privateKeyPem);
          }}
        >
          <SelectTrigger aria-label={`Use a key generated in this session for ${label}`} className="min-h-11 w-full sm:min-h-10">
            <SelectValue placeholder="Use a key generated in this session" />
          </SelectTrigger>
          <SelectContent className="rounded-2xl p-1.5">
            {keysForSelect.map((k) => (
              <SelectItem key={k.id} value={k.id} className="min-h-10 rounded-lg">
                <span className="font-mono text-[13px]">{k.algorithm}</span>
                <span className="ml-2 font-mono text-xs text-muted-foreground">{k.fingerprint.slice(0, 12)}</span>
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      ) : null}

      <Textarea
        id={id}
        rows={5}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        onFocus={() => setFocused(true)}
        onBlur={() => setFocused(false)}
        placeholder={`-----BEGIN ${expect.toUpperCase()} KEY-----`}
        spellCheck={false}
        autoComplete="off"
        aria-invalid={error || mismatch ? true : undefined}
        aria-describedby={describedBy}
        className={cn(
          "min-h-28 font-mono text-xs break-all md:text-xs",
          hide && "blur-[6px] transition-[filter]",
        )}
      />

      <div id={`${id}-detect`} aria-live="polite" className="flex min-h-6 flex-wrap items-center gap-2 text-sm">
        {current && !unreadable ? (
          <>
            <StatusPill tone={mismatch ? "warning" : "success"}>
              {current.kind === "public" ? "Public key" : "Private key"}
              {current.algorithm ? `, ${current.algorithm}` : ""}
            </StatusPill>
            {current.fingerprint ? (
              <span className="min-w-0 truncate font-mono text-xs text-muted-foreground" title={current.fingerprint}>
                fingerprint {current.fingerprint.slice(0, 16)}…
              </span>
            ) : null}
            {mismatch ? (
              <span className="text-warning">This looks like a {current.kind} key; this field needs a {expect} key.</span>
            ) : null}
          </>
        ) : null}
        {unreadable ? <span className="text-warning">This does not look like a PEM key.</span> : null}
      </div>
      {hint ? (
        <p id={`${id}-hint`} className="text-sm text-muted-foreground">
          {hint}
        </p>
      ) : null}
      <FieldError id={`${id}-err`}>{error}</FieldError>
    </div>
  );
}

/** Step panel with a numbered header for the workbench columns. */
export function StepPanel({
  step,
  title,
  description,
  icon,
  children,
  actions,
  id,
}: {
  step?: number;
  title: string;
  description?: ReactNode;
  icon?: LucideIcon;
  children: ReactNode;
  actions?: ReactNode;
  id?: string;
}) {
  return (
    <Panel
      id={id}
      icon={icon}
      title={step ? `${step}. ${title}` : title}
      description={description}
      actions={actions}
      className="scroll-mt-6"
    >
      <div className="space-y-5">{children}</div>
    </Panel>
  );
}

/** Controls left, live trace right; stacked on narrow screens. */
export function Workbench({ left, right }: { left: ReactNode; right: ReactNode }) {
  return (
    <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(0,24rem)] 2xl:grid-cols-[minmax(0,1fr)_28rem]">
      <div className="min-w-0 space-y-6">{left}</div>
      <div className="min-w-0 xl:sticky xl:top-6 xl:self-start">{right}</div>
    </div>
  );
}

/* ---------------------------------------------------------------- */
/* Trace panel with staged reveal                                    */
/* ---------------------------------------------------------------- */

export interface TraceEntry {
  /** Stable and unique per produced step. New ids slide in one after another. */
  id: string;
  icon?: LucideIcon;
  title: ReactNode;
  status?: TraceStatus;
  timingMs?: number | null;
  bytes?: number | null;
  detail?: ReactNode;
  explain?: ReactNode;
  explainTitle?: string;
}

/**
 * Operation trace for a workbench. Entries that arrive together are revealed one by one
 * (150ms apart) so a finished request still reads as a sequence. Reduced motion shows all at once.
 */
export function TracePanel({
  entries,
  title = "Operation trace",
  label,
  emptyText = "Run an operation and each real step appears here with its measured time and size.",
  actions,
}: {
  entries: TraceEntry[];
  title?: string;
  label?: string;
  emptyText?: string;
  actions?: ReactNode;
}) {
  const reduce = useReduced();
  const [shown, setShown] = useState<ReadonlySet<string>>(() => new Set());
  const pending = reduce ? undefined : entries.find((e) => !shown.has(e.id));
  const pendingId = pending?.id;
  const pendingRunning = pending?.status === "running";

  useEffect(() => {
    if (!pendingId) return;
    const t = setTimeout(() => setShown((s) => new Set(s).add(pendingId)), pendingRunning ? 0 : 150);
    return () => clearTimeout(t);
  }, [pendingId, pendingRunning]);

  const visible = reduce ? entries : entries.filter((e) => shown.has(e.id));

  return (
    <Panel title={title} actions={actions} className="min-w-0">
      {visible.length === 0 ? (
        <Inset className="text-sm text-muted-foreground" aria-live="polite">
          {emptyText}
        </Inset>
      ) : (
        <TraceList label={label ?? title}>
          {visible.map((e) => (
            <TraceStep
              key={e.id}
              icon={e.icon}
              title={e.title}
              status={e.status}
              timingMs={e.timingMs}
              bytes={e.bytes}
              detail={e.detail}
              explainTitle={e.explainTitle}
            >
              {e.explain}
            </TraceStep>
          ))}
        </TraceList>
      )}
    </Panel>
  );
}

/* ---------------------------------------------------------------- */
/* Proportional segment strip                                        */
/* ---------------------------------------------------------------- */

export interface Segment {
  id: string;
  label: string;
  bytes: number;
  description: ReactNode;
  /** True when the size is derived or estimated rather than reported directly. */
  approx?: boolean;
}

const TONES = ["bg-chart-1", "bg-chart-2", "bg-chart-3", "bg-chart-4", "bg-chart-5", "bg-chart-6"];

/**
 * Horizontal strip whose widths are proportional to byte sizes. Each segment is focusable;
 * hover or focus explains it. Legend rows repeat names and sizes so colour is never the only cue.
 */
export function SegmentStrip({ segments, ariaLabel }: { segments: Segment[]; ariaLabel: string }) {
  const reduce = useReduced();
  const total = segments.reduce((a, s) => a + Math.max(s.bytes, 0), 0) || 1;
  const [active, setActive] = useState<string | null>(null);
  const current = segments.find((s) => s.id === active) ?? null;

  return (
    <div className="space-y-3">
      <div role="group" aria-label={ariaLabel} className="flex h-11 w-full gap-[3px] overflow-hidden rounded-xl">
        {segments.map((s, i) => (
          <motion.button
            key={s.id}
            type="button"
            style={{ flexGrow: Math.max(s.bytes, 0), flexBasis: 0, minWidth: s.bytes > 0 ? 10 : 0, originX: 0 }}
            initial={reduce ? false : { scaleX: 0, opacity: 0 }}
            animate={{ scaleX: 1, opacity: active && active !== s.id ? 0.55 : 1 }}
            transition={{ duration: 0.4, ease: EASE, delay: reduce ? 0 : i * 0.06 }}
            onMouseEnter={() => setActive(s.id)}
            onMouseLeave={() => setActive(null)}
            onFocus={() => setActive(s.id)}
            onBlur={() => setActive(null)}
            aria-label={`${s.label}, ${formatBytes(s.bytes)}, ${((s.bytes / total) * 100).toFixed(1)} percent`}
            className={cn(
              "h-full rounded-md outline-none focus-visible:ring-3 focus-visible:ring-ring/60 focus-visible:ring-offset-2 focus-visible:ring-offset-surface",
              TONES[i % TONES.length],
            )}
          />
        ))}
      </div>
      <div aria-live="polite" className="min-h-[3.25rem] rounded-xl bg-surface-2/70 px-3.5 py-2.5 text-sm">
        {current ? (
          <>
            <p className="font-medium">
              {current.label} <span className="font-mono text-xs text-muted-foreground tabular">{formatBytes(current.bytes)}{current.approx ? " (derived)" : ""}</span>
            </p>
            <p className="text-muted-foreground">{current.description}</p>
          </>
        ) : (
          <p className="text-muted-foreground">Hover or focus a segment to see what it holds.</p>
        )}
      </div>
      <ul className="grid grid-cols-1 gap-x-4 gap-y-1.5 text-sm sm:grid-cols-2">
        {segments.map((s, i) => (
          <li key={s.id} className="flex items-center gap-2">
            <span aria-hidden className={cn("size-2.5 shrink-0 rounded-full", TONES[i % TONES.length])} />
            <span className="min-w-0 truncate">{s.label}</span>
            <span className="ml-auto font-mono text-xs text-muted-foreground tabular">
              {s.approx ? "≈ " : ""}
              {formatBytes(s.bytes)}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Copyable command line, shown with a terminal glyph. */
export function CommandLine({ command }: { command: string }) {
  return (
    <div className="flex items-start gap-2 rounded-xl bg-background/60 px-3 py-2.5">
      <Terminal className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
      <code className="min-w-0 flex-1 font-mono text-xs break-all whitespace-pre-wrap">{command}</code>
    </div>
  );
}
