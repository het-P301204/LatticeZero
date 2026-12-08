"use client";

import { RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { useCapabilities } from "@/lib/api/hooks";
import type { Capabilities } from "@/lib/api/types";
import { cn } from "@/lib/utils";

type Tone = "ok" | "warn" | "off" | "pending";

const TONE: Record<Tone, string> = {
  ok: "bg-success",
  warn: "bg-warning",
  off: "bg-danger",
  pending: "bg-muted-foreground/50 animate-pulse",
};

function opensslVersion(caps: Capabilities): string {
  const native = caps.providers.find((p) => p.id === "openssl-evp");
  const raw = native?.version ?? caps.tls?.openssl ?? "";
  const m = /OpenSSL\s+[\w.]+/.exec(raw);
  return m ? m[0] : "OpenSSL (version unknown)";
}

interface EngineStatusProps {
  /** Icon-only presentation for the collapsed sidebar rail. */
  compact?: boolean;
  className?: string;
}

/** Sidebar footer: OpenSSL native version, status dot and mode, from `GET /capabilities`. */
export function EngineStatus({ compact = false, className }: EngineStatusProps) {
  const { data, offline, refresh } = useCapabilities();

  let tone: Tone = "pending";
  let title = "Checking engine";
  let detail = "Contacting the LatticeZero engine";
  if (offline) {
    tone = "off";
    title = "Engine offline";
    detail = "Start the API, then retry";
  } else if (data) {
    const native = data.providers.find((p) => p.id === "openssl-evp");
    const allUp = data.providers.every((p) => p.available) && (native?.available ?? false);
    tone = allUp ? "ok" : "warn";
    title = opensslVersion(data);
    detail = `${allUp ? "Native engine ready" : "Partly available"}, ${data.app.mode} mode`;
  }

  const dot = <span aria-hidden className={cn("size-2.5 shrink-0 rounded-full", TONE[tone])} />;

  if (compact) {
    return (
      <Tooltip>
        <TooltipTrigger asChild>
          <button
            type="button"
            onClick={offline ? () => void refresh() : undefined}
            aria-label={`${title}. ${detail}`}
            className={cn("grid size-11 place-items-center rounded-xl hover:bg-muted", className)}
          >
            {dot}
          </button>
        </TooltipTrigger>
        <TooltipContent side="right">
          {title}: {detail}
        </TooltipContent>
      </Tooltip>
    );
  }

  return (
    <div
      role="status"
      aria-live="polite"
      className={cn("flex items-center gap-3 rounded-2xl bg-surface-2 px-3 py-2.5", className)}
    >
      {dot}
      <div className="min-w-0 flex-1">
        <p className={cn("truncate text-sm font-medium", !offline && data && "font-mono text-[13px]")}>{title}</p>
        <p className="truncate text-xs text-muted-foreground">{detail}</p>
      </div>
      {offline ? (
        <Button type="button" variant="ghost" size="icon-sm" aria-label="Retry engine connection" onClick={() => void refresh()}>
          <RefreshCw className="size-4" />
        </Button>
      ) : null}
    </div>
  );
}
