"use client";

import { AnimatePresence, motion } from "motion/react";
import { Check, ChevronsDownUp, ChevronsUpDown, Copy, Download, Eye, EyeOff, TriangleAlert } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { Button, type buttonVariants } from "@/components/ui/button";
import { saveBlob, saveText } from "@/lib/download";
import { formatInt } from "@/lib/format";
import { cn } from "@/lib/utils";
import type { VariantProps } from "class-variance-authority";
import { EASE, useReduced } from "./motion";

type ButtonLook = Pick<VariantProps<typeof buttonVariants>, "variant" | "size">;

interface CopyButtonProps extends ButtonLook {
  /** Text copied to the clipboard. */
  value: string;
  /** Visible label. Omit for an icon-only button (then `aria-label` is used). */
  label?: string;
  /** Accessible name for icon-only use. */
  "aria-label"?: string;
  disabled?: boolean;
  className?: string;
}

/** Copies `value`, swaps its icon to a check for 1.6s, and confirms with a toast. */
export function CopyButton({
  value,
  label,
  variant = "ghost",
  size,
  disabled,
  className,
  "aria-label": ariaLabel,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const reduce = useReduced();

  useEffect(() => () => clearTimeout(timer.current), []);

  const copy = useCallback(async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      toast.success("Copied to clipboard");
      clearTimeout(timer.current);
      timer.current = setTimeout(() => setCopied(false), 1600);
    } catch {
      toast.error("Could not copy. Select the text and copy it manually.");
    }
  }, [value]);

  const iconOnly = !label;
  return (
    <Button
      type="button"
      variant={variant}
      size={size ?? (iconOnly ? "icon-sm" : "sm")}
      disabled={disabled}
      onClick={copy}
      aria-label={iconOnly ? (copied ? "Copied" : (ariaLabel ?? "Copy")) : undefined}
      className={cn(iconOnly && "size-11 sm:size-9", className)}
    >
      <span className="relative grid size-4 place-items-center">
        <AnimatePresence mode="wait" initial={false}>
          <motion.span
            key={copied ? "check" : "copy"}
            initial={reduce ? false : { opacity: 0, scale: 0.6 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0, scale: reduce ? 1 : 0.6 }}
            transition={{ duration: 0.14, ease: EASE }}
            className="grid place-items-center"
          >
            {copied ? <Check className="size-4 text-success" /> : <Copy className="size-4" />}
          </motion.span>
        </AnimatePresence>
      </span>
      {label ? <span>{copied ? "Copied" : label}</span> : null}
    </Button>
  );
}

interface DownloadButtonProps extends ButtonLook {
  /** File name offered to the user. */
  filename: string;
  /** Text or a Blob to save. */
  data: string | Blob;
  /** MIME type for text data. */
  mime?: string;
  /** Visible label. Omit for an icon-only button. */
  label?: string;
  "aria-label"?: string;
  disabled?: boolean;
  className?: string;
}

/** Saves `data` as `filename` in the browser. */
export function DownloadButton({
  filename,
  data,
  mime,
  label,
  variant = "ghost",
  size,
  disabled,
  className,
  "aria-label": ariaLabel,
}: DownloadButtonProps) {
  const iconOnly = !label;
  return (
    <Button
      type="button"
      variant={variant}
      size={size ?? (iconOnly ? "icon-sm" : "sm")}
      disabled={disabled}
      aria-label={iconOnly ? (ariaLabel ?? `Download ${filename}`) : undefined}
      className={cn(iconOnly && "size-11 sm:size-9", className)}
      onClick={() => {
        if (typeof data === "string") saveText(data, filename, mime);
        else saveBlob(data, filename);
        toast.success(`Saved ${filename}`);
      }}
    >
      <Download className="size-4" aria-hidden />
      {label ? <span>{label}</span> : null}
    </Button>
  );
}

interface CryptoBlockProps {
  /** The cryptographic text: base64, hex, PEM. */
  value: string;
  /** Heading above the block, for example "Public key (PEM)". */
  label?: string;
  /** Wraps differently for hex (break anywhere) vs PEM (keeps line breaks). Display only. */
  format?: "base64" | "hex" | "pem" | "text";
  /** Blur until the user clicks Reveal, with a warning. Use for private keys and shared secrets. */
  secret?: boolean;
  /** Offer a download with this file name. */
  filename?: string;
  /** Lines visible before "Show all". Default 6. Set to 0 to never collapse. */
  collapseAfterLines?: number;
  className?: string;
}

const FILLER = "q7Zk3Vn2PxLm9RtBw4YcHs8DfGj5AeUo1NiXv6KaTr0CyMbQz";

/**
 * Monospace block for keys, ciphertext, hex and PEM. Long values collapse
 * with an expand control; copy and download are built in. The `secret` variant
 * never puts the real value in the DOM until revealed.
 */
export function CryptoBlock({
  value,
  label,
  format = "base64",
  secret = false,
  filename,
  collapseAfterLines = 6,
  className,
}: CryptoBlockProps) {
  const [revealed, setRevealed] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const hidden = secret && !revealed;
  const lines = value.split("\n").length;
  const approxLines = format === "pem" ? lines : Math.max(lines, Math.ceil(value.length / 64));
  const collapsible = collapseAfterLines > 0 && approxLines > collapseAfterLines && !hidden;
  const shown = hidden ? FILLER.repeat(Math.max(1, Math.min(4, Math.ceil(value.length / 200)))) : value;

  return (
    <div className={cn("rounded-2xl border border-border/60 bg-surface-2", className)}>
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 pt-3">
        <div className="flex min-w-0 items-center gap-2 text-sm font-medium">
          {label ? <span className="truncate">{label}</span> : null}
          <span className="font-mono text-xs font-normal text-muted-foreground tabular">
            {formatInt(value.length)} chars
          </span>
        </div>
        <div className="flex items-center gap-0.5">
          {secret ? (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => setRevealed((r) => !r)}
              aria-pressed={revealed}
            >
              {revealed ? <EyeOff className="size-4" aria-hidden /> : <Eye className="size-4" aria-hidden />}
              {revealed ? "Hide" : "Reveal"}
            </Button>
          ) : null}
          <CopyButton value={value} disabled={hidden} aria-label={label ? `Copy ${label}` : "Copy value"} />
          {filename ? (
            <DownloadButton
              filename={filename}
              data={value}
              disabled={hidden}
              aria-label={label ? `Download ${label}` : undefined}
            />
          ) : null}
        </div>
      </div>

      {secret && hidden ? (
        <p className="mx-4 mt-2 flex items-start gap-2 rounded-xl bg-warning/10 px-3 py-2 text-sm text-warning">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
          <span>Secret material. Reveal it only on a screen you trust; anyone who has it can decrypt or sign.</span>
        </p>
      ) : null}

      <div className="relative px-4 pb-3 pt-2">
        <pre
          tabIndex={0}
          aria-label={label}
          aria-hidden={hidden || undefined}
          className={cn(
            "scrollbar-thin overflow-x-auto font-mono text-[13px] leading-relaxed whitespace-pre-wrap text-foreground tabular rounded-lg",
            "break-all",
            collapsible && !expanded && "max-h-[9.5rem] overflow-y-hidden",
            hidden && "select-none blur-[7px]",
          )}
        >
          {shown}
        </pre>
        {collapsible && !expanded ? (
          <div
            aria-hidden
            className="pointer-events-none absolute inset-x-4 bottom-12 h-12 bg-gradient-to-t from-surface-2 to-transparent"
          />
        ) : null}
        {collapsible ? (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="mt-1 -ml-2 text-muted-foreground"
            aria-expanded={expanded}
            onClick={() => setExpanded((e) => !e)}
          >
            {expanded ? <ChevronsDownUp className="size-4" aria-hidden /> : <ChevronsUpDown className="size-4" aria-hidden />}
            {expanded ? "Show less" : "Show all"}
          </Button>
        ) : null}
      </div>
    </div>
  );
}
