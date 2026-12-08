"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { toast } from "sonner";
import { api, isApiError, type RequestOptions } from "@/lib/api/client";
import type { Settings } from "@/lib/api/types";
import { saveBlob } from "@/lib/download";

export type Params = NonNullable<RequestOptions["params"]>;

/** Message to show for any thrown value (ApiError messages are already user-facing). */
export function errorMessage(e: unknown): string {
  if (e instanceof Error && e.message) return e.message;
  return "The request did not complete. Check your connection and try again.";
}

const RETRY_DELAYS_MS = [2000, 4000, 8000];
const MAX_RETRY_AFTER_MS = 30_000;

/** Network failures, 429 and 5xx are worth retrying; 4xx such as 404 are not. */
function isTransient(e: unknown): boolean {
  if (!isApiError(e)) return true;
  return e.status === 0 || e.status === 429 || e.status >= 500;
}

interface QueryState<T> {
  key: string | null;
  data: T | null;
  error: unknown;
}

/**
 * Minimal GET hook. Keeps previous data while refetching. `pollMs` (declare it at module
 * level so it is stable) returns the delay for the next poll, or null to stop.
 */
export function useQuery<T>(path: string | null, params?: Params, pollMs?: (data: T) => number | null) {
  const paramsKey = params ? JSON.stringify(params) : "";
  const key = path === null ? null : `${path}?${paramsKey}`;
  const [state, setState] = useState<QueryState<T>>({ key: null, data: null, error: null });
  const [nonce, setNonce] = useState(0);

  useEffect(() => {
    if (path === null) return;
    const ctrl = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const parsed = paramsKey ? (JSON.parse(paramsKey) as Params) : undefined;
    const k = `${path}?${paramsKey}`;
    let failures = 0;
    const run = async () => {
      try {
        const data = await api.get<T>(path, { params: parsed, signal: ctrl.signal });
        failures = 0;
        setState({ key: k, data, error: null });
        const next = pollMs?.(data);
        if (next) timer = setTimeout(run, next);
      } catch (e) {
        if (ctrl.signal.aborted) return;
        if (pollMs && isTransient(e) && failures < RETRY_DELAYS_MS.length) {
          const hinted = isApiError(e) && e.retryAfter !== undefined ? e.retryAfter * 1000 : undefined;
          const delay = Math.min(hinted ?? RETRY_DELAYS_MS[failures], MAX_RETRY_AFTER_MS);
          failures += 1;
          timer = setTimeout(run, delay);
          return;
        }
        setState((prev) => ({ key: k, data: prev.key === k ? prev.data : null, error: e }));
      }
    };
    void run();
    return () => {
      ctrl.abort();
      clearTimeout(timer);
    };
  }, [path, paramsKey, nonce, pollMs]);

  const current = state.key === key;
  const refetch = useCallback(() => setNonce((n) => n + 1), []);
  return {
    data: current ? state.data : null,
    error: current ? state.error : null,
    loading: key !== null && !current,
    refetch,
  };
}

/**
 * Algorithm selection preseeded from the saved setting (`default_kem` / `default_signature`).
 * `allowed` must be module-level. An unavailable, invalid or late default never overrides a
 * choice the user already made, and errors keep `fallback`.
 */
export function useDefaultAlgorithm<T extends string>(
  field: "default_kem" | "default_signature",
  allowed: readonly T[],
  fallback: T,
): [T, (value: T) => void] {
  const [alg, setAlg] = useState<T>(fallback);
  const touched = useRef(false);
  useEffect(() => {
    const ctrl = new AbortController();
    api
      .get<Settings>("/settings", { signal: ctrl.signal })
      .then((s) => {
        const v = s?.[field] as string | undefined;
        if (!touched.current && v && (allowed as readonly string[]).includes(v)) setAlg(v as T);
      })
      .catch(() => undefined);
    return () => ctrl.abort();
  }, [field, allowed]);
  const choose = useCallback((value: T) => {
    touched.current = true;
    setAlg(value);
  }, []);
  return [alg, choose];
}

/** Blob downloads (reports, exports) with a per-item busy key. */
export function useDownload(onDone?: () => void) {
  const [busy, setBusy] = useState<string | null>(null);
  const run = useCallback(
    async (key: string, path: string, params: Params | undefined, fallbackName: string) => {
      setBusy(key);
      try {
        const { blob, filename } = await api.getBlob(path, { params });
        const name = filename ?? fallbackName;
        saveBlob(blob, name);
        toast.success(`Downloaded ${name}`);
        onDone?.();
        return true;
      } catch (e) {
        toast.error(errorMessage(e));
        return false;
      } finally {
        setBusy(null);
      }
    },
    [onDone],
  );
  return { busy, run };
}
