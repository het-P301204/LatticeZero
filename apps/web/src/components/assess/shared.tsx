"use client";

import { Download, FlaskConical, LoaderCircle, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { StatusPill } from "@/components/lz/badges";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import type { PqcStatus } from "@/lib/api/types";
import { cn } from "@/lib/utils";
import { pqcInfo } from "./meta";
import { useDownload, type Params } from "./use-api";

/** Persistent marker for seeded demo rows. Text, not colour alone. */
export function DemoBadge({ className, label = "Demo data" }: { className?: string; label?: string }) {
  return (
    <StatusPill tone="info" icon={FlaskConical} className={className}>
      {label}
    </StatusPill>
  );
}

export function PqcStatusPill({ status, className }: { status: PqcStatus | null | undefined; className?: string }) {
  const info = pqcInfo(status);
  if (!info) return <StatusPill tone="neutral" className={className}>No result</StatusPill>;
  return (
    <StatusPill tone={info.tone} className={className}>
      {info.short}
    </StatusPill>
  );
}

interface ConfirmDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: string;
  description: ReactNode;
  confirmLabel: string;
  busy?: boolean;
  onConfirm: () => void;
}

/** Destructive confirmation. Focus lands on Cancel (the first focusable control). */
export function ConfirmDialog({ open, onOpenChange, title, description, confirmLabel, busy, onConfirm }: ConfirmDialogProps) {
  return (
    <Dialog open={open} onOpenChange={(o) => (busy ? undefined : onOpenChange(o))}>
      <DialogContent className="rounded-[20px]">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button type="button" variant="outline" className="min-h-11 px-4" disabled={busy} onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button type="button" variant="destructive" className="min-h-11 px-4" disabled={busy} onClick={onConfirm}>
            {busy ? <LoaderCircle className="animate-spin" aria-hidden /> : null}
            {confirmLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export interface DownloadItem {
  key: string;
  label: string;
  path: string;
  params?: Params;
  filename: string;
  icon?: LucideIcon;
}

/** Row of download buttons. Each shows its own busy state while the blob is fetched. */
export function DownloadActions({
  items,
  onDone,
  className,
  variant = "outline",
}: {
  items: DownloadItem[];
  onDone?: () => void;
  className?: string;
  variant?: "outline" | "default" | "secondary";
}) {
  const { busy, run } = useDownload(onDone);
  return (
    <div className={cn("flex flex-wrap gap-2", className)}>
      {items.map((it) => {
        const Icon = it.icon ?? Download;
        const isBusy = busy === it.key;
        return (
          <Button
            key={it.key}
            type="button"
            variant={variant}
            className="min-h-11 px-4"
            disabled={busy !== null}
            aria-busy={isBusy}
            onClick={() => void run(it.key, it.path, it.params, it.filename)}
          >
            {isBusy ? <LoaderCircle className="animate-spin" aria-hidden /> : <Icon aria-hidden />}
            {isBusy ? "Preparing…" : it.label}
          </Button>
        );
      })}
    </div>
  );
}
