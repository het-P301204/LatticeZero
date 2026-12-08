"use client";

import { useCallback, useEffect, useSyncExternalStore } from "react";
import { api, isApiError, type ApiError } from "./client";
import type { Capabilities } from "./types";

type Status = "idle" | "loading" | "ready" | "error";
interface CapabilitiesState {
  status: Status;
  data: Capabilities | null;
  error: ApiError | null;
}

const IDLE: CapabilitiesState = { status: "idle", data: null, error: null };
let state: CapabilitiesState = IDLE;
const listeners = new Set<() => void>();

function set(next: CapabilitiesState) {
  state = next;
  listeners.forEach((l) => l());
}

async function load(force = false) {
  if (state.status === "loading" || (!force && state.status === "ready")) return;
  set({ ...state, status: "loading", error: null });
  try {
    set({ status: "ready", data: await api.get<Capabilities>("/capabilities"), error: null });
  } catch (e) {
    set({ status: "error", data: null, error: isApiError(e) ? e : null });
  }
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/**
 * Shared, cached `GET /capabilities`. Every consumer sees the same state; the
 * request is made once on first use. `refresh()` re-checks (e.g. after the engine was offline).
 */
export function useCapabilities() {
  const snapshot = useSyncExternalStore(
    subscribe,
    () => state,
    () => IDLE,
  );
  useEffect(() => {
    void load();
  }, []);
  const refresh = useCallback(() => load(true), []);
  return {
    ...snapshot,
    loading: snapshot.status === "idle" || snapshot.status === "loading",
    offline: snapshot.status === "error",
    refresh,
  };
}
