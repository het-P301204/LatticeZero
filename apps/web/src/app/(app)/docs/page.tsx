import type { Metadata } from "next";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";
import { DocsContent } from "@/components/resources/DocsContent";

export const metadata: Metadata = { title: "Documentation" };

export default function Page() {
  return (
    <>
      <PageHeader title="Documentation" description="Concepts, formats, the readiness model and how to check results yourself." />
      <Reveal delay={0.05}>
        <DocsContent />
      </Reveal>
    </>
  );
}
