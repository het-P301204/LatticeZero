"use client";

import { useEffect, useMemo, useReducer, type RefObject } from "react";
import { usePageActive } from "./hooks";

export const SPEEDS = [0.5, 0.75, 1, 1.5, 2] as const;

export interface StepperState {
  index: number;
  playing: boolean;
  speed: number;
}

export type StepperAction =
  | { type: "next" }
  | { type: "prev" }
  | { type: "goto"; index: number }
  | { type: "play" }
  | { type: "pause" }
  | { type: "toggle" }
  | { type: "restart" }
  | { type: "advance" }
  | { type: "speed"; speed: number };

export function initialStepper(): StepperState {
  return { index: 0, playing: false, speed: 1 };
}

const clamp = (n: number, lo: number, hi: number) => Math.min(hi, Math.max(lo, n));

/** Pure state machine behind the step controls. `count` is the number of steps. */
export function createStepperReducer(count: number) {
  const last = count - 1;
  const reduce = (state: StepperState, action: StepperAction): StepperState => {
    switch (action.type) {
      case "next": {
        const index = clamp(state.index + 1, 0, last);
        return { ...state, index, playing: index >= last ? false : state.playing };
      }
      case "prev":
        return { ...state, index: clamp(state.index - 1, 0, last) };
      case "goto": {
        const index = clamp(action.index, 0, last);
        return { ...state, index, playing: index >= last ? false : state.playing };
      }
      case "play":
        // Pressing play on the finished walkthrough starts it again.
        return state.index >= last ? { ...state, index: 0, playing: true } : { ...state, playing: true };
      case "pause":
        return { ...state, playing: false };
      case "toggle":
        return reduce(state, { type: state.playing ? "pause" : "play" });
      case "restart":
        return { ...state, index: 0, playing: false };
      case "advance": {
        if (!state.playing) return state;
        const index = clamp(state.index + 1, 0, last);
        return { ...state, index, playing: index < last };
      }
      case "speed":
        return { ...state, speed: clamp(action.speed, SPEEDS[0], SPEEDS[SPEEDS.length - 1]) };
    }
  };
  return reduce;
}

/**
 * Step controller with optional auto-play. One timeout per step (no animation-frame loop), and it
 * only runs while the element is visible, so an idle or hidden demo costs no CPU.
 */
export function useStepper(count: number, dwellMs: number, activeRef: RefObject<Element | null>) {
  const reducer = useMemo(() => createStepperReducer(count), [count]);
  const [state, dispatch] = useReducer(reducer, undefined, initialStepper);
  const active = usePageActive(activeRef);

  useEffect(() => {
    if (!state.playing || !active) return;
    const id = setTimeout(() => dispatch({ type: "advance" }), dwellMs / state.speed);
    return () => clearTimeout(id);
  }, [state.playing, state.index, state.speed, active, dwellMs]);

  return { state, dispatch, active };
}
