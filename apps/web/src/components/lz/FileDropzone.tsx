"use client";

import { AnimatePresence, motion } from "motion/react";
import { FileIcon, UploadCloud, X } from "lucide-react";
import { useCallback, useId, useRef, useState, type DragEvent } from "react";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { formatBytes, formatBytesHuman } from "@/lib/format";
import { cn } from "@/lib/utils";
import { EASE, useReduced } from "./motion";

export interface FileRejection {
  file: File;
  reason: "too_large" | "empty";
  message: string;
}

export interface DropzoneFile {
  file: File;
  /** 0..1 upload or processing progress. Omit to hide the bar. */
  progress?: number;
  /** Error text for this file (shown in the list). */
  error?: string;
}

interface FileDropzoneProps {
  /** Called with the files that passed validation. */
  onFiles: (files: File[]) => void;
  /** Called with files that failed validation (also shown inline). */
  onReject?: (rejections: FileRejection[]) => void;
  /** Allow several files. Default false. */
  multiple?: boolean;
  /** Maximum size per file in bytes (the API limit is `capabilities.limits.max_file_bytes`). */
  maxBytes?: number;
  /** `accept` attribute, for example ".lzero". */
  accept?: string;
  /** Visible name of the control; also the accessible name of the button. */
  label?: string;
  /** Helper text under the label. Defaults to a size limit sentence when `maxBytes` is set. */
  description?: string;
  /** Files already chosen, rendered below with progress and a remove button. */
  files?: DropzoneFile[];
  onRemove?: (file: File) => void;
  disabled?: boolean;
  className?: string;
}

/**
 * Drag-and-drop zone with a keyboard-accessible "Choose" button, multiple-file
 * support, per-file size validation and optional per-file progress.
 */
export function FileDropzone({
  onFiles,
  onReject,
  multiple = false,
  maxBytes,
  accept,
  label = "Choose a file",
  description,
  files,
  onRemove,
  disabled,
  className,
}: FileDropzoneProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);
  const [errors, setErrors] = useState<string[]>([]);
  const reduce = useReduced();
  const uid = useId();
  const descId = `${uid}-desc`;
  const errId = `${uid}-err`;

  const helper = description ?? (maxBytes ? `Up to ${formatBytesHuman(maxBytes)} per file. Files are processed by the LatticeZero engine on this machine.` : undefined);

  const handle = useCallback(
    (list: FileList | File[] | null) => {
      if (!list || disabled) return;
      const incoming = Array.from(list);
      const picked = multiple ? incoming : incoming.slice(0, 1);
      const ok: File[] = [];
      const bad: FileRejection[] = [];
      for (const file of picked) {
        if (file.size === 0) bad.push({ file, reason: "empty", message: `${file.name} is empty. Choose a file with content.` });
        else if (maxBytes && file.size > maxBytes)
          bad.push({
            file,
            reason: "too_large",
            message: `${file.name} is ${formatBytes(file.size)}, over the ${formatBytesHuman(maxBytes)} limit. Choose a smaller file.`,
          });
        else ok.push(file);
      }
      if (!multiple && incoming.length > 1) {
        setErrors([`Only one file at a time. Using ${picked[0].name}.`, ...bad.map((b) => b.message)]);
      } else {
        setErrors(bad.map((b) => b.message));
      }
      if (bad.length) onReject?.(bad);
      if (ok.length) onFiles(ok);
    },
    [disabled, maxBytes, multiple, onFiles, onReject],
  );

  const onDrop = (e: DragEvent) => {
    e.preventDefault();
    setDragging(false);
    handle(e.dataTransfer.files);
  };

  return (
    <div className={cn("space-y-3", className)}>
      <motion.div
        onDragEnter={(e) => {
          e.preventDefault();
          if (!disabled) setDragging(true);
        }}
        onDragOver={(e) => e.preventDefault()}
        onDragLeave={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setDragging(false);
        }}
        onDrop={onDrop}
        animate={reduce ? undefined : { scale: dragging ? 1.01 : 1 }}
        transition={{ duration: 0.18, ease: EASE }}
        data-dragging={dragging || undefined}
        className={cn(
          "flex flex-col items-center gap-3 rounded-2xl border-2 border-dashed border-input bg-surface-2 px-5 py-8 text-center transition-colors",
          dragging && "border-primary bg-primary/8",
          disabled && "opacity-60",
        )}
      >
        <span className={cn("grid size-12 place-items-center rounded-full bg-surface text-primary-text ring-1 ring-border", dragging && "ring-primary")}>
          <UploadCloud className="size-6" aria-hidden />
        </span>
        <div className="space-y-1">
          <p className="font-medium">{dragging ? "Drop to add" : "Drag and drop here"}</p>
          {helper ? (
            <p id={descId} className="mx-auto max-w-[48ch] text-sm text-muted-foreground">
              {helper}
            </p>
          ) : null}
        </div>
        <Button type="button" variant="outline" disabled={disabled} onClick={() => inputRef.current?.click()} aria-describedby={helper ? descId : undefined}>
          {label}
        </Button>
        <input
          ref={inputRef}
          type="file"
          className="sr-only"
          tabIndex={-1}
          aria-hidden
          multiple={multiple}
          accept={accept}
          disabled={disabled}
          onChange={(e) => {
            handle(e.target.files);
            e.target.value = "";
          }}
        />
      </motion.div>

      <div id={errId} role="alert" aria-live="assertive">
        {errors.length > 0 ? (
          <ul className="space-y-1 text-sm text-danger">
            {errors.map((m, i) => (
              <li key={`${m}-${i}`}>{m}</li>
            ))}
          </ul>
        ) : null}
      </div>

      {files && files.length > 0 ? (
        <ul className="space-y-2" aria-label="Selected files">
          <AnimatePresence initial={false}>
            {files.map(({ file, progress, error }) => (
              <motion.li
                key={`${file.name}-${file.size}-${file.lastModified}`}
                layout={!reduce}
                initial={reduce ? false : { opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, transition: { duration: 0.12 } }}
                transition={{ duration: 0.2, ease: EASE }}
                className="rounded-2xl border border-border/60 bg-surface-2 p-3"
              >
                <div className="flex items-center gap-3">
                  <FileIcon className="size-5 shrink-0 text-muted-foreground" aria-hidden />
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm font-medium">{file.name}</p>
                    <p className="font-mono text-xs text-muted-foreground tabular">{formatBytes(file.size)}</p>
                  </div>
                  {onRemove ? (
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      className="size-11 sm:size-9"
                      aria-label={`Remove ${file.name}`}
                      onClick={() => onRemove(file)}
                    >
                      <X className="size-4" />
                    </Button>
                  ) : null}
                </div>
                {progress !== undefined ? (
                  <Progress value={Math.round(progress * 100)} aria-label={`${file.name} progress`} className="mt-2.5 h-1.5" />
                ) : null}
                {error ? <p className="mt-2 text-sm text-danger">{error}</p> : null}
              </motion.li>
            ))}
          </AnimatePresence>
        </ul>
      ) : null}
    </div>
  );
}
