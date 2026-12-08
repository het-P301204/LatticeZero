import type { ReactNode } from "react";
import { AppShell } from "@/components/lz/AppShell";
import { LabKeysProvider } from "@/lib/lab-keys";

export default function AppLayout({ children }: { children: ReactNode }) {
  return (
    <LabKeysProvider>
      <AppShell>{children}</AppShell>
    </LabKeysProvider>
  );
}
