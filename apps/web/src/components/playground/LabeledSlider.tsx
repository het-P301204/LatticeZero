"use client";

import { useEffect, useId, useRef } from "react";
import { Slider } from "@/components/ui/slider";
import { cn } from "@/lib/utils";

interface LabeledSliderProps {
  label: string;
  value: number;
  min: number;
  max: number;
  step?: number;
  onChange: (value: number) => void;
  /** Visible value text, for example `10 years`. Also announced as the slider's value text. */
  display: string;
  hint?: string;
  className?: string;
}

/**
 * Slider with a visible label and value. The Radix thumb is the focusable `role="slider"`
 * element, so the accessible name and value text are set on it directly.
 */
export function LabeledSlider({ label, value, min, max, step = 1, onChange, display, hint, className }: LabeledSliderProps) {
  const id = useId();
  const wrap = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const thumb = wrap.current?.querySelector('[role="slider"]');
    if (!thumb) return;
    thumb.setAttribute("aria-labelledby", `${id}-label`);
    thumb.setAttribute("aria-valuetext", display);
    if (hint) thumb.setAttribute("aria-describedby", `${id}-hint`);
  }, [id, display, hint]);

  return (
    <div className={cn("space-y-2", className)}>
      <div className="flex items-baseline justify-between gap-3">
        <span id={`${id}-label`} className="text-sm font-medium">
          {label}
        </span>
        <span className="font-mono text-sm tabular text-primary-text">{display}</span>
      </div>
      <div ref={wrap} className="py-2">
        <Slider value={[value]} min={min} max={max} step={step} onValueChange={(v) => onChange(v[0] ?? value)} />
      </div>
      {hint ? (
        <p id={`${id}-hint`} className="text-xs text-muted-foreground">
          {hint}
        </p>
      ) : null}
    </div>
  );
}
