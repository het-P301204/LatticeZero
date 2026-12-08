"use client";

import { motion } from "motion/react";
import { Pause, Play, RotateCcw, SkipBack, SkipForward, Zap } from "lucide-react";
import { useId, useRef, useState, type KeyboardEvent } from "react";
import { StatusPill } from "@/components/lz/badges";
import { EASE, SPRING, useReduced } from "@/components/lz/motion";
import { Panel } from "@/components/lz/Panel";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { useCapabilities } from "@/lib/api/hooks";
import { cn } from "@/lib/utils";
import { LabeledSlider } from "./LabeledSlider";
import { KemStage } from "./KemStage";
import { StepPanel } from "./StepPanel";
import { DEFAULT_MESSAGE, KEM_STEPS } from "./kem-model";
import { useMediaQuery } from "./hooks";
import { useStepper } from "./stepper";
import { useRealKem } from "./useRealKem";

const DWELL_MS = 4200;
const MAX_MESSAGE = 64;
/** Keys the walkthrough handles; sliders, tabs and text fields keep their own arrow keys. */
const OWN_ARROWS = 'input, textarea, select, [role="slider"], [role="tab"], [role="switch"]';

export function KemDemo() {
  const reduce = useReduced();
  const vertical = useMediaQuery("(max-width: 767px)");
  const root = useRef<HTMLElement>(null);
  const { state, dispatch } = useStepper(KEM_STEPS.length, DWELL_MS, root);
  const [realMode, setRealMode] = useState(false);
  const [message, setMessage] = useState(DEFAULT_MESSAGE);
  const caps = useCapabilities();
  const real = useRealKem();
  const switchId = useId();

  const kemAvailable = caps.data ? caps.data.algorithms.some((a) => a.id === "ML-KEM-768" && a.available) : false;
  const unavailable = caps.loading
    ? "Checking whether the engine is reachable."
    : caps.offline
      ? "The LatticeZero engine is offline, so only the illustration is available. Start the API and retry."
      : !kemAvailable
        ? "This engine build does not provide ML-KEM-768."
        : null;

  const bound = realMode && real.data ? real.data : null;
  const step = state.index;
  const def = KEM_STEPS[step];
  const last = step === KEM_STEPS.length - 1;

  function toggleReal(on: boolean) {
    setRealMode(on);
    if (on && !unavailable && real.status !== "running") void real.run(message.slice(0, MAX_MESSAGE) || DEFAULT_MESSAGE);
  }

  function onKeyDown(e: KeyboardEvent<HTMLElement>) {
    const t = e.target as HTMLElement;
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === " ") {
      if (t !== e.currentTarget) return; // Space on a button or switch activates it.
      e.preventDefault();
      dispatch({ type: "toggle" });
      return;
    }
    if (t.closest(OWN_ARROWS)) return;
    if (e.key === "ArrowRight") dispatch({ type: "next" });
    else if (e.key === "ArrowLeft") dispatch({ type: "prev" });
    else if (e.key === "Home") dispatch({ type: "goto", index: 0 });
    else if (e.key === "End") dispatch({ type: "goto", index: KEM_STEPS.length - 1 });
    else if (e.key === "r" || e.key === "R") dispatch({ type: "restart" });
    else return;
    e.preventDefault();
  }

  const label = bound ? (
    <StatusPill tone="success">Real operation · measured</StatusPill>
  ) : realMode && real.status === "running" ? (
    <StatusPill tone="pending">Running real operations…</StatusPill>
  ) : (
    <StatusPill tone="neutral">Illustration</StatusPill>
  );

  return (
    <section
      ref={root}
      tabIndex={0}
      onKeyDown={onKeyDown}
      aria-label="How ML-KEM works: interactive walkthrough. Space plays or pauses, left and right arrows change step, Home and End jump, R restarts."
      aria-keyshortcuts="Space ArrowLeft ArrowRight Home End R"
      className="space-y-4 rounded-[20px] outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
    >
      <p className="sr-only" aria-live="polite" aria-atomic="true">
        Step {step + 1} of {KEM_STEPS.length}: {def.title}. {def.summary}
      </p>

      <Panel
        title="How ML-KEM works"
        description="Alice and Bob agree on a shared secret over an open channel, then use it to protect a message."
        actions={label}
        padding="lg"
      >
        {/* Real operations */}
        <div className="mb-5 flex flex-wrap items-center gap-x-5 gap-y-3 rounded-2xl border border-border/60 bg-surface-2 px-4 py-3">
          <div className="flex items-center gap-3">
            <Switch id={switchId} checked={realMode} onCheckedChange={toggleReal} disabled={Boolean(unavailable)} aria-describedby={`${switchId}-help`} />
            <label htmlFor={switchId} className="flex items-center gap-1.5 text-sm font-medium">
              <Zap className="size-4 text-primary-text" aria-hidden />
              Use real operations
            </label>
          </div>
          <p id={`${switchId}-help`} className="min-w-0 flex-1 text-sm text-muted-foreground">
            {unavailable ??
              (real.status === "running"
                ? `Calling the engine: ${real.stage ?? "starting"}…`
                : real.status === "error"
                  ? `Real run failed: ${real.error}`
                  : bound
                    ? "Public values, sizes, timings and secret fingerprints below come from the engine. Secrets and private keys are never shown."
                    : "Off: the picture is a conceptual illustration with standard FIPS 203 sizes.")}
          </p>
          {unavailable && caps.offline ? (
            <Button type="button" variant="outline" size="sm" onClick={() => void caps.refresh()}>
              Retry
            </Button>
          ) : null}
          {realMode && !unavailable ? (
            <div className="flex w-full flex-wrap items-center gap-2 sm:w-auto">
              <label htmlFor={`${switchId}-msg`} className="sr-only">
                Message to encrypt
              </label>
              <Input
                id={`${switchId}-msg`}
                value={message}
                maxLength={MAX_MESSAGE}
                onChange={(e) => setMessage(e.target.value)}
                className="h-9 w-full rounded-xl font-mono text-xs sm:w-64"
              />
              <Button type="button" size="sm" variant="outline" disabled={real.status === "running" || !message} onClick={() => void real.run(message)}>
                Run again
              </Button>
            </div>
          ) : null}
        </div>

        {/* Stage */}
        <div className="overflow-hidden rounded-3xl border border-border/60 bg-gradient-to-b from-surface-2/60 to-surface p-2 sm:p-4">
          <KemStage step={step} speed={state.speed} reduced={reduce} vertical={vertical} message={bound?.message ?? message} real={bound} />
        </div>

        {/* Controls */}
        <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-3">
          <div className="flex items-center gap-1.5" role="group" aria-label="Playback">
            <Button type="button" variant="outline" size="icon" className="size-11 sm:size-10" onClick={() => dispatch({ type: "restart" })} aria-label="Restart">
              <RotateCcw />
            </Button>
            <Button type="button" variant="outline" size="icon" className="size-11 sm:size-10" onClick={() => dispatch({ type: "prev" })} disabled={step === 0} aria-label="Previous step">
              <SkipBack />
            </Button>
            <Button
              type="button"
              className="h-11 min-w-28 gap-2 px-4 sm:h-10"
              onClick={() => dispatch({ type: "toggle" })}
              aria-label={state.playing ? "Pause" : last ? "Replay" : "Play"}
            >
              {state.playing ? <Pause /> : <Play />}
              {state.playing ? "Pause" : last ? "Replay" : "Play"}
            </Button>
            <Button type="button" variant="outline" size="icon" className="size-11 sm:size-10" onClick={() => dispatch({ type: "next" })} disabled={last} aria-label="Next step">
              <SkipForward />
            </Button>
          </div>
          <LabeledSlider
            className="w-44 space-y-0"
            label="Speed"
            value={state.speed}
            min={0.5}
            max={2}
            step={0.25}
            display={`${state.speed}×`}
            onChange={(speed) => dispatch({ type: "speed", speed })}
          />
          <p className="ml-auto hidden text-xs text-muted-foreground lg:block">
            Keyboard: <kbd className="rounded bg-muted px-1.5 py-0.5 font-mono">Space</kbd> play,{" "}
            <kbd className="rounded bg-muted px-1.5 py-0.5 font-mono">←</kbd> <kbd className="rounded bg-muted px-1.5 py-0.5 font-mono">→</kbd> step,{" "}
            <kbd className="rounded bg-muted px-1.5 py-0.5 font-mono">R</kbd> restart
          </p>
        </div>

        {/* Scrubber */}
        <ol className="mt-4 flex items-center justify-between gap-0.5 sm:gap-1" aria-label="Steps">
          {KEM_STEPS.map((s, i) => {
            const active = i === step;
            return (
              <li key={s.id} className="flex min-w-0 flex-1 justify-center">
                <button
                  type="button"
                  onClick={() => dispatch({ type: "goto", index: i })}
                  aria-label={`Go to step ${i + 1}: ${s.title}`}
                  aria-current={active ? "step" : undefined}
                  title={s.title}
                  className="relative grid size-7 place-items-center sm:size-9 rounded-full outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
                >
                  {active ? (
                    <motion.span layoutId="kem-dot" transition={reduce ? { duration: 0 } : SPRING} className="absolute inset-0.5 rounded-full bg-brand-gradient" />
                  ) : null}
                  <span className={cn("relative font-mono text-xs tabular", active ? "font-semibold text-white" : i < step ? "text-primary-text" : "text-muted-foreground")}>
                    {i + 1}
                  </span>
                </button>
              </li>
            );
          })}
        </ol>
        <div className="mt-2 h-1 overflow-hidden rounded-full bg-muted" aria-hidden>
          <motion.div
            className="h-full origin-left rounded-full bg-brand-gradient"
            animate={{ scaleX: (step + 1) / KEM_STEPS.length }}
            transition={reduce ? { duration: 0 } : { duration: 0.4, ease: EASE }}
          />
        </div>
      </Panel>

      <Panel padding="lg">
        <StepPanel step={step} real={bound} />
      </Panel>
    </section>
  );
}
