import { Radar, Send, Timer } from "lucide-react";
import Link from "next/link";
import { BrandMark, Wordmark } from "@/components/lz/brand";
import { LatticeField } from "@/components/lz/LatticeField";
import { Reveal } from "@/components/lz/motion";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export function Hero() {
  return (
    <Reveal>
      <section aria-labelledby="hero-title" className="relative isolate overflow-hidden rounded-[20px] border bg-surface">
        <LatticeField fade="left" className="-z-10" />
        <div className="relative max-w-[44rem] px-6 py-10 sm:px-10 sm:py-14">
          <div className="flex items-center gap-3">
            <BrandMark size={44} animate />
            <Wordmark className="text-3xl" />
          </div>
          <h1 id="hero-title" className="mt-8 text-[clamp(2rem,1.3rem+2.6vw,3.25rem)] leading-[1.08]">
            Post-quantum security, measured — not imagined.
          </h1>
          <p className="mt-4 max-w-[55ch] text-base text-muted-foreground sm:text-lg">
            Run real ML-KEM and ML-DSA operations, watch hybrid TLS handshakes, and check how ready a website is for the
            post-quantum transition. Every number comes from an operation that actually ran.
          </p>
          <div className="mt-8 flex flex-wrap gap-3">
            <Link href="/assess/scanner" className={cn(buttonVariants({ size: "lg" }), "min-h-11 px-5")}>
              <Radar aria-hidden />
              Scan a website
            </Link>
            <Link href="/lab/encryption" className={cn(buttonVariants({ size: "lg", variant: "outline" }), "min-h-11 px-5")}>
              <Send aria-hidden />
              Encrypt a message
            </Link>
            <Link href="/research/benchmarks" className={cn(buttonVariants({ size: "lg", variant: "outline" }), "min-h-11 px-5")}>
              <Timer aria-hidden />
              Run a benchmark
            </Link>
          </div>
        </div>
      </section>
    </Reveal>
  );
}
