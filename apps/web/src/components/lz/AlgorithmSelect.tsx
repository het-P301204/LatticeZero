"use client";

import { useId, type ReactNode } from "react";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";

export interface AlgorithmOption<T extends string = string> {
  /** Value sent to the API, for example `ML-KEM-768`. */
  value: T;
  /** Display text; defaults to `value`. */
  label?: string;
  /** Short note shown under the label in the list, for example "FIPS 203, category 3". */
  description?: string;
  /** Group heading, for example "Post-quantum" or "Classical". Options sharing a group are listed together. */
  group?: string;
  disabled?: boolean;
  /** Optional trailing element (badge) inside the list item. */
  trailing?: ReactNode;
}

interface AlgorithmSelectProps<T extends string> {
  options: readonly AlgorithmOption<T>[];
  value: T;
  onValueChange: (value: T) => void;
  /** Visible label (required: no placeholder-only labels). */
  label: string;
  /** Helper text under the control; linked with `aria-describedby`. */
  description?: string;
  disabled?: boolean;
  className?: string;
  id?: string;
}

/** Labelled select for algorithm ids. Generic over the option value type, with optional grouping. */
export function AlgorithmSelect<T extends string>({
  options,
  value,
  onValueChange,
  label,
  description,
  disabled,
  className,
  id,
}: AlgorithmSelectProps<T>) {
  const autoId = useId();
  const controlId = id ?? `algo-${autoId}`;
  const descId = description ? `${controlId}-desc` : undefined;

  const groups: { name: string | null; items: AlgorithmOption<T>[] }[] = [];
  for (const option of options) {
    const name = option.group ?? null;
    const existing = groups.find((g) => g.name === name);
    if (existing) existing.items.push(option);
    else groups.push({ name, items: [option] });
  }

  const renderItem = (o: AlgorithmOption<T>) => (
    <SelectItem key={o.value} value={o.value} disabled={o.disabled} className="min-h-10 rounded-lg">
      <span className="flex w-full min-w-0 items-center justify-between gap-3">
        <span className="flex min-w-0 flex-col">
          <span className="font-mono text-[13px] in-data-[slot=select-trigger]:truncate">{o.label ?? o.value}</span>
          {/* Wraps in the open list; truncates inside the closed trigger so narrow layouts never overflow. */}
          {o.description ? (
            <span className="text-xs text-muted-foreground in-data-[slot=select-trigger]:truncate">{o.description}</span>
          ) : null}
        </span>
        {o.trailing}
      </span>
    </SelectItem>
  );

  return (
    <div className={cn("min-w-0 space-y-1.5", className)}>
      <Label htmlFor={controlId}>{label}</Label>
      <Select value={value} onValueChange={(v) => onValueChange(v as T)} disabled={disabled}>
        <SelectTrigger id={controlId} aria-describedby={descId} className="w-full min-w-0 text-left font-mono text-[13px]">
          <SelectValue />
        </SelectTrigger>
        <SelectContent className="rounded-2xl p-1.5">
          {groups.map((g) =>
            g.name ? (
              <SelectGroup key={g.name}>
                <SelectLabel>{g.name}</SelectLabel>
                {g.items.map(renderItem)}
              </SelectGroup>
            ) : (
              g.items.map(renderItem)
            ),
          )}
        </SelectContent>
      </Select>
      {description ? (
        <p id={descId} className="text-sm text-muted-foreground">
          {description}
        </p>
      ) : null}
    </div>
  );
}
