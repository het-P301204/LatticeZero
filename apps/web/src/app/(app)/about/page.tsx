import type { Metadata } from "next";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";
import { AboutContent } from "@/components/resources/AboutContent";

export const metadata: Metadata = { title: "About LatticeZero" };

export default function Page() {
  return (
    <>
      <PageHeader title="About LatticeZero" description="What the project is for, what it promises and what it does not." />
      <Reveal delay={0.05}>
        <AboutContent />
      </Reveal>
    </>
  );
}
