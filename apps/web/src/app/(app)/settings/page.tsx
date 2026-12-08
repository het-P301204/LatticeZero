import type { Metadata } from "next";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";
import { SettingsPanel } from "@/components/resources/SettingsPanel";

export const metadata: Metadata = { title: "Settings" };

export default function Page() {
  return (
    <>
      <PageHeader title="Settings" description="Retention, defaults, appearance and demo data. The engine panel shows what this installation can do." />
      <Reveal delay={0.05}>
        <SettingsPanel />
      </Reveal>
    </>
  );
}
