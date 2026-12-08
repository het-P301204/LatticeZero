import { AlertOctagon, Inbox, RotateCw, ShieldCheck, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { isApiError } from "@/lib/api/client";
import { cn } from "@/lib/utils";

interface EmptyStateProps {
  /** Lucide icon. Defaults to an inbox. */
  icon?: LucideIcon;
  /** Short heading, for example "No scans yet". */
  title: string;
  /** One sentence that says what to do next. */
  children?: ReactNode;
  /** The one action, usually a `Button` or link. */
  action?: ReactNode;
  className?: string;
}

/** Empty screen as an invitation: icon, sentence, one action. */
export function EmptyState({ icon: Icon = Inbox, title, children, action, className }: EmptyStateProps) {
  return (
    <div className={cn("flex flex-col items-center gap-4 rounded-2xl border border-dashed px-6 py-12 text-center", className)}>
      <span className="grid size-12 place-items-center rounded-full bg-surface-2 text-primary-text ring-1 ring-border">
        <Icon className="size-6" aria-hidden />
      </span>
      <div className="space-y-1.5">
        <h3 className="text-lg">{title}</h3>
        {children ? <p className="mx-auto max-w-[52ch] text-sm text-muted-foreground">{children}</p> : null}
      </div>
      {action}
    </div>
  );
}

interface ErrorStateProps {
  /** Heading. Defaults to "Something went wrong". Say what happened. */
  title?: string;
  /** What happened and how to fix it. Ignored when `error` carries a message. */
  message?: string;
  /** An `ApiError` or any error; its message and code are shown. */
  error?: unknown;
  /** Shows a retry button when provided. */
  onRetry?: () => void;
  retryLabel?: string;
  className?: string;
}

/** Error panel announced to assistive tech. Never apologises; states cause and remedy. */
export function ErrorState({
  title = "Something went wrong",
  message,
  error,
  onRetry,
  retryLabel = "Try again",
  className,
}: ErrorStateProps) {
  const text = error instanceof Error ? error.message : (message ?? "The request did not complete. Check your connection and try again.");
  const code = isApiError(error) ? error.code : null;
  return (
    <div
      role="alert"
      className={cn("flex flex-col items-start gap-3 rounded-2xl border border-danger/40 bg-danger/8 p-5", className)}
    >
      <div className="flex items-start gap-3">
        <AlertOctagon className="mt-0.5 size-5 shrink-0 text-danger" aria-hidden />
        <div className="space-y-1">
          <h3 className="text-base">{title}</h3>
          <p className="max-w-[65ch] text-sm text-muted-foreground">{text}</p>
          {code ? <p className="font-mono text-xs text-muted-foreground">Error code: {code}</p> : null}
        </div>
      </div>
      {onRetry ? (
        <Button type="button" variant="outline" size="sm" onClick={onRetry}>
          <RotateCw className="size-4" aria-hidden />
          {retryLabel}
        </Button>
      ) : null}
    </div>
  );
}

/** Standard privacy statement for pages that send data to the local engine. */
export function ProcessingNotice({ className }: { className?: string }) {
  return (
    <p className={cn("flex items-start gap-2 text-sm text-muted-foreground", className)}>
      <ShieldCheck className="mt-0.5 size-4 shrink-0 text-primary-text" aria-hidden />
      <span>Runs in the LatticeZero engine on this machine — not end-to-end encrypted.</span>
    </p>
  );
}
