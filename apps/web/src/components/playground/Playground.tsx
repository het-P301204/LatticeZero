"use client";

import { motion } from "motion/react";
import { BadgeCheck, FileSignature, GitMerge, Handshake, KeyRound, Lock, Route, ShieldAlert, type LucideIcon } from "lucide-react";
import { useSyncExternalStore, type ComponentType } from "react";
import { EASE, SPRING, useReduced } from "@/components/lz/motion";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { AesGcmModule } from "./modules/AesGcmModule";
import { ClassicalModule } from "./modules/ClassicalModule";
import { HybridTlsModule } from "./modules/HybridTlsModule";
import { MigrationModule } from "./modules/MigrationModule";
import { SharedSecretModule } from "./modules/SharedSecretModule";
import { SignaturesModule } from "./modules/SignaturesModule";
import { TamperingModule } from "./modules/TamperingModule";
import { KemDemo } from "./KemDemo";

export interface PlaygroundModule {
  id: string;
  label: string;
  icon: LucideIcon;
  Component: ComponentType;
}

export const MODULES: PlaygroundModule[] = [
  { id: "ml-kem", label: "How ML-KEM works", icon: KeyRound, Component: KemDemo },
  { id: "classical", label: "Classical encryption", icon: Lock, Component: ClassicalModule },
  { id: "shared-secret", label: "Shared secret", icon: Handshake, Component: SharedSecretModule },
  { id: "aes-gcm", label: "AES-GCM", icon: BadgeCheck, Component: AesGcmModule },
  { id: "signatures", label: "Signatures", icon: FileSignature, Component: SignaturesModule },
  { id: "hybrid-tls", label: "Hybrid TLS", icon: GitMerge, Component: HybridTlsModule },
  { id: "tampering", label: "Tampering", icon: ShieldAlert, Component: TamperingModule },
  { id: "migration", label: "Migration", icon: Route, Component: MigrationModule },
];

const IDS = new Set(MODULES.map((m) => m.id));

function subscribeHash(notify: () => void) {
  window.addEventListener("hashchange", notify);
  return () => window.removeEventListener("hashchange", notify);
}

export function Playground() {
  const reduce = useReduced();
  // Deep link: /lab/playground#aes-gcm. The server snapshot is empty so markup matches on hydration.
  const hash = useSyncExternalStore(subscribeHash, () => window.location.hash.slice(1), () => "");
  const active = IDS.has(hash) ? hash : MODULES[0].id;

  function select(id: string) {
    window.location.hash = id;
  }

  return (
    <Tabs value={active} onValueChange={select} className="gap-4">
      <div className="-mx-1 overflow-x-auto px-1 pb-1">
        <TabsList className="h-auto min-w-max gap-1 rounded-2xl p-1.5" aria-label="Playground modules">
          {MODULES.map((m) => {
            const Icon = m.icon;
            const on = m.id === active;
            return (
              <TabsTrigger
                key={m.id}
                value={m.id}
                className="h-11 flex-none gap-2 rounded-xl px-3.5 data-active:bg-transparent data-active:shadow-none dark:data-active:border-transparent dark:data-active:bg-transparent"
              >
                {on ? <motion.span layoutId="module-pill" transition={reduce ? { duration: 0 } : SPRING} className="absolute inset-0 -z-0 rounded-xl border border-primary/30 bg-surface shadow-sm" /> : null}
                <Icon className={on ? "relative text-primary-text" : "relative"} aria-hidden />
                <span className="relative">{m.label}</span>
              </TabsTrigger>
            );
          })}
        </TabsList>
      </div>

      {MODULES.map((m) =>
        m.id === active ? (
          <TabsContent key={m.id} value={m.id} className="text-base" tabIndex={-1}>
            <motion.div initial={reduce ? false : { opacity: 0, y: 8 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.26, ease: EASE }}>
              <m.Component />
            </motion.div>
          </TabsContent>
        ) : null,
      )}
    </Tabs>
  );
}
