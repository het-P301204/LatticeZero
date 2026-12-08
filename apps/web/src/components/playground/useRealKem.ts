"use client";

import { useCallback, useEffect, useReducer, useRef } from "react";
import { isApiError } from "@/lib/api/client";
import { runRealKem, type RealRun, type RealStage } from "./real-kem";

export interface RealState {
  status: "idle" | "running" | "done" | "error";
  stage: RealStage | null;
  data: RealRun | null;
  error: string | null;
}

type Action =
  | { type: "start" }
  | { type: "stage"; stage: RealStage }
  | { type: "done"; data: RealRun }
  | { type: "fail"; error: string };

const INITIAL: RealState = { status: "idle", stage: null, data: null, error: null };

function reducer(state: RealState, a: Action): RealState {
  switch (a.type) {
    case "start":
      return { status: "running", stage: null, data: null, error: null };
    case "stage":
      return { ...state, stage: a.stage };
    case "done":
      return { status: "done", stage: null, data: a.data, error: null };
    case "fail":
      return { status: "error", stage: null, data: null, error: a.error };
  }
}

/** Runs the real API chain on demand and exposes its non-secret results. */
export function useRealKem() {
  const [state, dispatch] = useReducer(reducer, INITIAL);
  const abort = useRef<AbortController | null>(null);

  useEffect(() => () => abort.current?.abort(), []);

  const run = useCallback(async (message: string) => {
    abort.current?.abort();
    const ctrl = new AbortController();
    abort.current = ctrl;
    dispatch({ type: "start" });
    try {
      const data = await runRealKem(message, { signal: ctrl.signal, onStage: (stage) => dispatch({ type: "stage", stage }) });
      if (!ctrl.signal.aborted) dispatch({ type: "done", data });
    } catch (e) {
      if (ctrl.signal.aborted) return;
      dispatch({
        type: "fail",
        error: isApiError(e) ? e.message : "The real operation failed unexpectedly.",
      });
    }
  }, []);

  return { ...state, run };
}
