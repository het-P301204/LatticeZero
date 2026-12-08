"use client";

import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from "react";

export type SessionKeyKind = "kem" | "signature";

/** A key pair generated in this browser tab. Lives in memory only: never written to storage or the URL. */
export interface SessionKey {
  id: string;
  kind: SessionKeyKind;
  /** Algorithm id such as `ML-KEM-768` or `ML-DSA-65`. */
  algorithm: string;
  publicKeyPem: string;
  privateKeyPem: string;
  fingerprint: string;
  createdAt: number;
}

export type NewSessionKey = Omit<SessionKey, "id" | "createdAt">;

interface LabKeysValue {
  keys: SessionKey[];
  kemKeys: SessionKey[];
  signatureKeys: SessionKey[];
  addKey: (key: NewSessionKey) => SessionKey;
  removeKey: (id: string) => void;
  /** Forget every key generated in this session. */
  clear: () => void;
}

const INERT: LabKeysValue = {
  keys: [],
  kemKeys: [],
  signatureKeys: [],
  addKey: (k) => ({ ...k, id: "inert", createdAt: Date.now() }),
  removeKey: () => {},
  clear: () => {},
};

const LabKeysContext = createContext<LabKeysValue>(INERT);

let counter = 0;

/**
 * Holds keys generated on the lab pages so a recipient key from "PQC encryption"
 * can be reused in "File encryption", and a signing key across signature tabs.
 * React state only; a page reload clears everything.
 */
export function LabKeysProvider({ children }: { children: ReactNode }) {
  const [keys, setKeys] = useState<SessionKey[]>([]);

  const addKey = useCallback((key: NewSessionKey) => {
    counter += 1;
    const full: SessionKey = { ...key, id: `sk-${counter}`, createdAt: Date.now() };
    setKeys((prev) => [full, ...prev.filter((k) => k.fingerprint !== key.fingerprint || k.kind !== key.kind)]);
    return full;
  }, []);
  const removeKey = useCallback((id: string) => setKeys((prev) => prev.filter((k) => k.id !== id)), []);
  const clear = useCallback(() => setKeys([]), []);

  const value = useMemo<LabKeysValue>(
    () => ({
      keys,
      kemKeys: keys.filter((k) => k.kind === "kem"),
      signatureKeys: keys.filter((k) => k.kind === "signature"),
      addKey,
      removeKey,
      clear,
    }),
    [keys, addKey, removeKey, clear],
  );

  return <LabKeysContext.Provider value={value}>{children}</LabKeysContext.Provider>;
}

export function useLabKeys(): LabKeysValue {
  return useContext(LabKeysContext);
}
