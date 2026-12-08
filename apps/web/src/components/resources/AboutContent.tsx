"use client";

import { motion } from "motion/react";
import { BadgeX, CheckCircle2, Gauge, Handshake, ShieldOff, Telescope } from "lucide-react";
import { BrandMark, EASE, Inset, Panel, StatusPill, Wordmark, useReduced } from "@/components/lz";
import { useCapabilities } from "@/lib/api/hooks";
import { ExternalLink } from "./CodeBlock";

const PRINCIPLES = [
  ["Real operations only", "Every cryptographic result comes from pyca/cryptography or OpenSSL 3.5. There are no hand-written primitives and no simulated outputs."],
  ["Measured, not imagined", "Timings, sizes and handshake bytes are taken from real runs on your machine. Illustrations are labelled as illustrations."],
  ["No quantum-safe guarantees", "A good score or a successful hybrid handshake describes what was observed. It is not a promise that anything is safe against a quantum computer."],
  ["No FIPS validation claim", "The algorithms implement FIPS 203, 204 and 205, but LatticeZero is not a FIPS 140 validated module."],
  ["Not independently audited", "The code and threat model are open for review. Treat the tool as a lab instrument, not a certified product."],
] as const;

const IN_SCOPE = [
  "Post-quantum KEM encryption, file encryption and signatures",
  "Hybrid TLS handshakes against a local lab",
  "Website TLS scanning, a transparent readiness score and a migration roadmap",
  "Benchmarks and a reference of the standards",
];

const ACKS: [string, string, string][] = [
  ["OpenSSL", "Post-quantum algorithms and the TLS stack used by the engine.", "https://openssl-library.org/"],
  ["pyca/cryptography", "Maintained Python bindings for the classical and post-quantum primitives.", "https://cryptography.io/"],
  ["Open Quantum Safe", "Community work that made post-quantum software practical.", "https://openquantumsafe.org/"],
  ["NIST PQC project", "The standardisation process behind FIPS 203, 204 and 205.", "https://csrc.nist.gov/projects/post-quantum-cryptography"],
];

export function AboutContent() {
  const reduce = useReduced();
  const caps = useCapabilities();
  const v = caps.data?.app;

  return (
    <div className="space-y-6">
      <section aria-label="LatticeZero" className="flex flex-col gap-6 rounded-[20px] border bg-surface p-6 sm:flex-row sm:items-center sm:p-8">
        <BrandMark size={72} animate title="LatticeZero mark" />
        <div className="min-w-0">
          <motion.p
            className="text-[2.25rem] leading-none"
            initial={reduce ? false : { opacity: 0, x: -8 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ duration: 0.4, ease: EASE, delay: 0.25 }}
          >
            <Wordmark />
          </motion.p>
          <motion.p
            className="mt-3 max-w-[48ch] font-display text-lg text-muted-foreground"
            initial={reduce ? false : { opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ duration: 0.5, ease: EASE, delay: 0.55 }}
          >
            Post-quantum security, measured — not imagined.
          </motion.p>
        </div>
      </section>

      <Panel title="Mission" icon={Telescope}>
        <p className="max-w-[70ch] text-[0.95rem] leading-relaxed">
          LatticeZero is an open-source laboratory for post-quantum cryptography. It lets you run the new NIST algorithms, watch hybrid TLS
          negotiate, assess how ready a website is, and benchmark the trade-offs, with every number tied to a real operation.
        </p>
      </Panel>

      <Panel title="Honesty principles" icon={CheckCircle2} description="What the project promises, and what it does not.">
        <dl className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {PRINCIPLES.map(([t, d], i) => (
            <Inset key={t}>
              <dt className="flex items-center gap-2 font-display text-base font-semibold">
                {i >= 2 ? <BadgeX className="size-4 shrink-0 text-warning" aria-hidden /> : <CheckCircle2 className="size-4 shrink-0 text-success" aria-hidden />}
                {t}
              </dt>
              <dd className="mt-1.5 text-sm text-muted-foreground">{d}</dd>
            </Inset>
          ))}
        </dl>
      </Panel>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <Panel title="In scope" icon={Gauge}>
          <ul className="list-disc space-y-1.5 pl-5 text-sm marker:text-muted-foreground">
            {IN_SCOPE.map((t) => (
              <li key={t}>{t}</li>
            ))}
          </ul>
          <p className="mt-4 text-sm text-muted-foreground">
            Governance, risk and compliance work lives in a separate, future project, QuantumGovern. It can import the versioned assessment
            export (<span className="font-mono">latticezero.assessment/v1</span>) that this app produces.
          </p>
        </Panel>

        <Panel title="Versions and licence" icon={ShieldOff}>
          <dl className="grid grid-cols-1 gap-3 text-sm sm:grid-cols-2">
            <div>
              <dt className="text-muted-foreground">LatticeZero</dt>
              <dd className="mt-0.5 font-mono tabular">{v?.version ?? (caps.offline ? "Engine offline" : "…")}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground">Scanner</dt>
              <dd className="mt-0.5 font-mono tabular">{v?.scanner_version ?? (caps.offline ? "Engine offline" : "…")}</dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-muted-foreground">Licence</dt>
              <dd className="mt-1">
                <StatusPill tone="info">Apache-2.0</StatusPill>
              </dd>
            </div>
          </dl>
        </Panel>
      </div>

      <Panel title="Standards" description="The algorithms follow these publications.">
        <ul className="flex flex-wrap gap-2">
          {[
            ["FIPS 203 (ML-KEM)", "https://csrc.nist.gov/pubs/fips/203/final"],
            ["FIPS 204 (ML-DSA)", "https://csrc.nist.gov/pubs/fips/204/final"],
            ["FIPS 205 (SLH-DSA)", "https://csrc.nist.gov/pubs/fips/205/final"],
            ["RFC 8446 (TLS 1.3)", "https://www.rfc-editor.org/rfc/rfc8446"],
          ].map(([label, href]) => (
            <li key={href}>
              <a
                href={href}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex min-h-11 items-center rounded-full border bg-surface-2 px-4 text-sm transition-colors hover:border-primary/50 sm:min-h-9"
              >
                {label}
                <span className="sr-only"> (opens in a new tab)</span>
              </a>
            </li>
          ))}
        </ul>
        <p className="mt-3 text-sm text-muted-foreground">More references are listed in the documentation.</p>
      </Panel>

      <Panel title="Acknowledgements" icon={Handshake}>
        <ul className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          {ACKS.map(([name, desc, href]) => (
            <li key={name} className="text-sm">
              <ExternalLink href={href}>{name}</ExternalLink>
              <p className="mt-0.5 text-muted-foreground">{desc}</p>
            </li>
          ))}
        </ul>
      </Panel>
    </div>
  );
}
