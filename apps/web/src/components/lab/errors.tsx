"use client";

import { AlertOctagon } from "lucide-react";
import { isApiError } from "@/lib/api/client";
import { cn } from "@/lib/utils";

export interface ErrorInfo {
  message: string;
  hint?: string;
  code?: string;
  retryAfter?: number;
}

const HINTS: Record<string, string> = {
  invalid_key:
    "Paste the whole PEM, including the BEGIN and END lines. Use a public key to encrypt or verify, and a private key to decrypt or sign.",
  authentication_failed:
    "The data could not be authenticated. The key may not match this package, or the package was changed. The engine gives no further detail on purpose.",
  malformed_package: "This is not a LatticeZero package. Paste the full armored text, or choose the .lzero file again.",
  payload_too_large: "Use a smaller input. The size limit is shown next to the field.",
  validation_error: "Check that every required field is filled in and that the values are valid.",
  unsupported_algorithm: "Pick another algorithm. Settings lists the algorithms the engine can run.",
  disabled_in_public_mode: "This action is turned off in public mode. Run LatticeZero locally to use it.",
  queue_full: "The engine is busy. Wait a few seconds and try again.",
  engine_unavailable: "Start the API (see the README), then try again.",
  network_error: "Start the API (see the README) and check that the web app can reach /api/v1.",
};

/** Normalise any thrown value into a message, an optional fix hint and an optional retry delay. */
export function describeError(error: unknown): ErrorInfo {
  if (isApiError(error)) {
    const hint =
      error.code === "rate_limited"
        ? error.retryAfter
          ? `Too many requests. Try again in ${error.retryAfter} second${error.retryAfter === 1 ? "" : "s"}.`
          : "Too many requests. Wait a moment, then try again."
        : HINTS[error.code];
    return { message: error.message, hint, code: error.code, retryAfter: error.retryAfter };
  }
  if (error instanceof Error) return { message: error.message };
  return { message: "The operation did not complete." };
}

interface ErrorNoteProps {
  error: unknown;
  id?: string;
  title?: string;
  className?: string;
}

/** Inline error: what happened, how to fix it. Announced to assistive technology. */
export function ErrorNote({ error, id, title, className }: ErrorNoteProps) {
  if (!error) return null;
  const info = describeError(error);
  return (
    <div
      id={id}
      role="alert"
      className={cn("flex items-start gap-3 rounded-2xl border border-danger/40 bg-danger/8 p-4 text-sm", className)}
    >
      <AlertOctagon className="mt-0.5 size-4 shrink-0 text-danger" aria-hidden />
      <div className="min-w-0 space-y-1">
        {title ? <p className="font-medium">{title}</p> : null}
        <p>{info.message}</p>
        {info.hint ? <p className="text-muted-foreground">{info.hint}</p> : null}
        {info.code ? <p className="font-mono text-xs text-muted-foreground">Error code: {info.code}</p> : null}
      </div>
    </div>
  );
}

/** Field-level validation message wired with `aria-describedby`. */
export function FieldError({ id, children }: { id: string; children?: string | null }) {
  if (!children) return null;
  return (
    <p id={id} role="alert" className="text-sm text-danger">
      {children}
    </p>
  );
}
