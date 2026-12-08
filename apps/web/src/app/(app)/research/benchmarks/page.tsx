import type { Metadata } from "next";
import { PageHeader } from "@/components/lz/PageHeader";
import { Reveal } from "@/components/lz/motion";
import { BenchmarkWorkbench } from "@/components/research/benchmarks/BenchmarkWorkbench";

export const metadata: Metadata = { title: "Benchmarking" };

export default function Page() {
  return (
    <>
      <PageHeader
        title="Benchmarking"
        description="Measure post-quantum and classical algorithms on this machine. Every number comes from a real run."
      />
      <Reveal delay={0.05}>
        <BenchmarkWorkbench />
      </Reveal>
    </>
  );
}
