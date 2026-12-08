"use client";

import { useSyncExternalStore } from "react";

const noopSubscribe = () => () => {};

/** `false` during SSR and the first hydration pass, `true` afterwards. */
export function useMounted(): boolean {
  return useSyncExternalStore(
    noopSubscribe,
    () => true,
    () => false,
  );
}

/** True on Apple platforms (used to show the command key vs Ctrl). Stable `false` on the server. */
export function useIsMac(): boolean {
  return useSyncExternalStore(
    noopSubscribe,
    () => /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent),
    () => false,
  );
}

/**
 * Create a hook for a boolean persisted in localStorage. SSR-safe: returns
 * `fallback` on the server and during hydration, then the stored value.
 */
export function createStoredBoolean(key: string, fallback = false) {
  const listeners = new Set<() => void>();
  const read = () => {
    try {
      const v = window.localStorage.getItem(key);
      return v === null ? fallback : v === "1";
    } catch {
      return fallback;
    }
  };
  const subscribe = (cb: () => void) => {
    listeners.add(cb);
    const onStorage = (e: StorageEvent) => {
      if (e.key === key) cb();
    };
    window.addEventListener("storage", onStorage);
    return () => {
      listeners.delete(cb);
      window.removeEventListener("storage", onStorage);
    };
  };
  const write = (next: boolean) => {
    try {
      window.localStorage.setItem(key, next ? "1" : "0");
    } catch {
      /* storage unavailable: state just will not persist */
    }
    listeners.forEach((l) => l());
  };
  return function useStoredBoolean(): [boolean, (next: boolean) => void] {
    const value = useSyncExternalStore(subscribe, read, () => fallback);
    return [value, write];
  };
}
