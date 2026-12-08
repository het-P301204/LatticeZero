"use client";

import { motion } from "motion/react";
import { useEffect, useState, type ReactNode } from "react";
import { SPRING, useReduced } from "@/components/lz";
import { cn } from "@/lib/utils";
import { CodeBlock, ExternalLink } from "./CodeBlock";

const OPENSSL_CMD = "openssl s_client -groups X25519MLKEM768 -connect host:443 -brief";
const OPENSSL_FULL = "openssl s_client -groups X25519MLKEM768 -connect host:443";

const SECTIONS = [
  { id: "concepts", title: "Concepts" },
  { id: "formats", title: "File formats" },
  { id: "readiness", title: "Readiness model" },
  { id: "scanner-safety", title: "Scanner safety" },
  { id: "verify-tls", title: "Verify hybrid TLS yourself" },
  { id: "api", title: "API" },
  { id: "deployment", title: "Deployment modes" },
  { id: "limitations", title: "Limitations" },
  { id: "standards", title: "Standards and references" },
] as const;

const CATEGORIES: [string, number][] = [
  ["Post-quantum or hybrid key establishment", 35],
  ["TLS protocol and configuration", 20],
  ["Authentication and signature readiness", 20],
  ["Symmetric cryptographic configuration", 10],
  ["Certificate management indicators", 10],
  ["Supporting HTTPS security controls", 5],
];

const BANDS = [
  ["0 to 24", "Early-stage"],
  ["25 to 49", "Developing"],
  ["50 to 74", "Transitioning"],
  ["75 to 89", "Advanced transition"],
  ["90 to 100", "High observed readiness"],
];

const STANDARDS: [string, string, string][] = [
  ["FIPS 203", "Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)", "https://csrc.nist.gov/pubs/fips/203/final"],
  ["FIPS 204", "Module-Lattice-Based Digital Signature Standard (ML-DSA)", "https://csrc.nist.gov/pubs/fips/204/final"],
  ["FIPS 205", "Stateless Hash-Based Digital Signature Standard (SLH-DSA)", "https://csrc.nist.gov/pubs/fips/205/final"],
  ["SP 800-38D", "Recommendation for GCM and GMAC", "https://csrc.nist.gov/pubs/sp/800/38/d/final"],
  ["RFC 5869", "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)", "https://www.rfc-editor.org/rfc/rfc5869"],
  ["RFC 8446", "The Transport Layer Security (TLS) Protocol Version 1.3", "https://www.rfc-editor.org/rfc/rfc8446"],
  ["draft-ietf-tls-ecdhe-mlkem", "Post-quantum hybrid ECDHE-MLKEM key agreement for TLS 1.3 (Internet-Draft)", "https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/"],
  ["NIST IR 8547", "Transition to Post-Quantum Cryptography Standards", "https://csrc.nist.gov/pubs/ir/8547/ipd"],
  ["OpenSSL 3.5 documentation", "Post-quantum algorithm and TLS group support", "https://docs.openssl.org/3.5/"],
  ["Open Quantum Safe", "Open-source post-quantum software and research project", "https://openquantumsafe.org/"],
];

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section id={id} aria-labelledby={`${id}-h`} className="scroll-mt-24 rounded-[20px] border bg-surface p-6 sm:p-7">
      <h2 id={`${id}-h`} className="mb-4 text-[1.375rem]">
        {title}
      </h2>
      <div className="max-w-[72ch] space-y-4 text-[0.95rem] leading-relaxed [&_h3]:mt-6 [&_h3]:mb-1 [&_h3]:text-base [&_li]:marker:text-muted-foreground [&_ul]:list-disc [&_ul]:space-y-1.5 [&_ul]:pl-5">
        {children}
      </div>
    </section>
  );
}

const M = ({ children }: { children: ReactNode }) => <span className="font-mono text-[0.9em]">{children}</span>;

function Toc({ active }: { active: string }) {
  const reduce = useReduced();
  return (
    <nav aria-label="On this page" className="lg:sticky lg:top-6">
      <p className="mb-2 px-3 text-sm font-medium text-muted-foreground">On this page</p>
      <ul className="flex gap-1 overflow-x-auto pb-2 lg:flex-col lg:overflow-visible lg:pb-0">
        {SECTIONS.map((s) => {
          const on = s.id === active;
          return (
            <li key={s.id} className="shrink-0">
              <a
                href={`#${s.id}`}
                aria-current={on ? "location" : undefined}
                className={cn(
                  "relative flex min-h-11 items-center rounded-xl px-3 text-sm whitespace-nowrap transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/50 lg:min-h-9",
                  on ? "text-foreground" : "text-muted-foreground hover:text-foreground",
                )}
              >
                {on ? (
                  <motion.span
                    layoutId="docs-toc"
                    aria-hidden
                    className="absolute inset-0 rounded-xl bg-surface-2"
                    transition={reduce ? { duration: 0 } : SPRING}
                  />
                ) : null}
                <span className="relative">{s.title}</span>
              </a>
            </li>
          );
        })}
      </ul>
    </nav>
  );
}

export function DocsContent() {
  const [active, setActive] = useState<string>(SECTIONS[0].id);

  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const visible = new Set<string>();
    const io = new IntersectionObserver(
      (entries) => {
        for (const e of entries) {
          if (e.isIntersecting) visible.add(e.target.id);
          else visible.delete(e.target.id);
        }
        const first = SECTIONS.find((s) => visible.has(s.id));
        if (first) setActive(first.id);
      },
      { rootMargin: "-10% 0px -70% 0px" },
    );
    SECTIONS.forEach((s) => {
      const el = document.getElementById(s.id);
      if (el) io.observe(el);
    });
    return () => io.disconnect();
  }, []);

  return (
    <div className="grid grid-cols-1 gap-8 lg:grid-cols-[13rem_minmax(0,1fr)]">
      <Toc active={active} />
      <div className="min-w-0 space-y-6">
        <Section id="concepts" title="Concepts">
          <h3>A KEM is not encryption</h3>
          <p>
            ML-KEM (FIPS 203) is a key-encapsulation mechanism. Given a public key it produces a ciphertext and a shared secret; the holder of
            the private key recovers the same secret from the ciphertext. It never encrypts your data directly. To encrypt a message LatticeZero
            feeds the shared secret through HKDF-SHA-384 and uses the result as an AES-256-GCM key. That pattern is called KEM-DEM.
          </p>
          <p>
            ML-KEM uses implicit rejection: a modified ciphertext does not raise an error, it yields a different, pseudo-random secret. The
            failure shows up later, when authenticated decryption rejects the message.
          </p>
          <h3>Hybrid key exchange is not post-quantum authentication</h3>
          <p>
            A hybrid TLS group such as <M>X25519MLKEM768</M> combines a classical and a post-quantum key exchange, so recorded traffic stays
            confidential if either one holds. It says nothing about who the server is. Authentication still depends on the certificate and its
            signature, which is ECDSA or RSA on almost every public site. LatticeZero reports key exchange and certificate authentication as
            separate properties.
          </p>
          <h3>Signatures protect integrity, not confidentiality</h3>
          <p>
            ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) prove that a message was signed by the holder of a private key and has not changed. They do
            not hide the message. A valid signature also does not prove legal identity: you must obtain the public key through a channel you
            trust.
          </p>
        </Section>

        <Section id="formats" title="File formats">
          <p>
            <M>.lzero</M> is an encrypted package. It holds a version, the algorithm identifiers, the ML-KEM ciphertext, a random HKDF salt, a
            nonce, a small metadata block and the AES-256-GCM ciphertext with its tag. The whole header is authenticated as additional data, so
            changing an algorithm identifier or the metadata makes decryption fail. Each package uses a fresh encapsulation, so every AES key is
            used once.
          </p>
          <p>
            <M>.lzsig</M> is a JSON signature file produced by the signatures lab. It carries the signature and the information needed to pick
            the right verifier. Verification reports validity, the message SHA-256 and the public key fingerprint.
          </p>
          <p>
            These are LatticeZero formats, not interchange standards. The byte-level layout and field list are in <M>docs/FORMATS.md</M> in the
            repository.
          </p>
        </Section>

        <Section id="readiness" title="Readiness model">
          <p>
            The readiness score is a custom engineering assessment of externally observable TLS settings. It is not a NIST compliance score and
            does not mean a site is quantum-safe. It totals 100 points across six categories, and each readiness report lists every check,
            the points awarded and the evidence behind it.
          </p>
          <ul>
            {CATEGORIES.map(([name, points]) => (
              <li key={name}>
                {name}: up to <M>{points}</M> points
              </li>
            ))}
          </ul>
          <p>Scores map to five bands:</p>
          <ul>
            {BANDS.map(([range, name]) => (
              <li key={name}>
                <M>{range}</M>: {name}
              </li>
            ))}
          </ul>
          <p>
            <strong>Unknown is not a failure.</strong> When a probe is inconclusive, those points are left out instead of being scored as
            fail, and <em>coverage</em> reports what share of the model could be observed. Read the score together with the coverage and the
            confidence on each category.
          </p>
        </Section>

        <Section id="scanner-safety" title="Scanner safety">
          <ul>
            <li>
              <strong>SSRF protection.</strong> The scanner accepts only HTTPS-style targets on allowed ports (443 by default), resolves the
              name itself and rejects the scan if any address is private, loopback, link-local, reserved or otherwise non-public. It then
              connects to the address it validated, so DNS rebinding cannot swap the target.
            </li>
            <li>
              <strong>Low-impact probes.</strong> About nine TLS handshakes and one HEAD request per scan. No port scanning, no cipher
              enumeration loops, no redirects followed, and response headers are capped at 64 KiB.
            </li>
            <li>
              <strong>Limits and consent.</strong> Per-client rate limiting, a small global concurrency, and an explicit confirmation that you
              are authorised to assess the target.
            </li>
            <li>
              <strong>CDN edge caveat.</strong> A public scan observes whatever answers on the internet: usually a CDN or reverse proxy. The
              result describes that edge, not the origin servers behind it, and can differ between vantage points.
            </li>
          </ul>
        </Section>

        <Section id="verify-tls" title="Verify hybrid TLS yourself">
          <p>
            You do not have to trust this app. With OpenSSL 3.5 or newer you can offer the hybrid group and read what the server chose. Replace{" "}
            <M>host</M> with the site you want to check.
          </p>
          <CodeBlock label="OpenSSL command (brief output)" code={OPENSSL_CMD} />
          <p>
            Look for the line <M>Negotiated TLS1.3 group: X25519MLKEM768</M>. If the group is <M>X25519</M> or another classical group, the
            server did not choose the hybrid under these conditions.
          </p>
          <CodeBlock label="OpenSSL command (full output)" code={OPENSSL_FULL} />
          <p>
            In the full output, OpenSSL 3.5 prints the same <M>Negotiated TLS1.3 group</M> line; for a classical group it also prints a{" "}
            <M>Peer Temp Key</M> line such as <M>X25519, 253 bits</M>. Neither line says anything about the certificate: check the{" "}
            <M>Peer signature type</M> and the certificate chain separately.
          </p>
          <p>A failed negotiation shows that the group was not negotiated for your client and network path. It does not prove the server lacks support.</p>
        </Section>

        <Section id="api" title="API">
          <p>
            Everything in the interface is backed by a versioned HTTP API under <M>/api/v1</M>. In local mode the interactive OpenAPI
            documentation is served at{" "}
            <a href="/api/docs" target="_blank" rel="noopener noreferrer" className="text-accent underline underline-offset-4 hover:text-foreground">
              /api/docs<span className="sr-only"> (opens in a new tab)</span>
            </a>{" "}
            and the schema at <M>/api/openapi.json</M>. Errors share one shape: <M>{`{"error": {"code": "...", "message": "..."}}`}</M>.
          </p>
          <p>The repository documents the full contract in <M>docs/API.md</M>.</p>
        </Section>

        <Section id="deployment" title="Deployment modes">
          <ul>
            <li>
              <strong>Local</strong> (default): one trusted user on this machine. Secret reveal, scan history and demo data are available.
              Never expose a local instance to a network, because it has no authentication.
            </li>
            <li>
              <strong>Public</strong>: a shared demonstration posture. Secret reveal, history listing, settings changes and demo seeding are
              disabled and limits are lower. It is not a multi-tenant service.
            </li>
          </ul>
        </Section>

        <Section id="limitations" title="Limitations">
          <ul>
            <li>Operations run on the server side of LatticeZero. Nothing here is end-to-end encrypted.</li>
            <li>Secrets pass through Python objects that cannot be wiped from memory.</li>
            <li>Benchmarks come from one machine and do not include native memory use.</li>
            <li>Scan results depend on network path, client offer order and CDN behaviour.</li>
            <li>The cryptography is not FIPS-validated and the project has not been independently audited.</li>
          </ul>
        </Section>

        <Section id="standards" title="Standards and references">
          <ul className="!list-none !pl-0">
            {STANDARDS.map(([name, desc, url]) => (
              <li key={name} className="flex flex-col gap-0.5 sm:flex-row sm:gap-3">
                <span className="shrink-0 font-mono text-sm sm:w-56">{name}</span>
                <span>
                  <ExternalLink href={url}>{desc}</ExternalLink>
                </span>
              </li>
            ))}
          </ul>
        </Section>
      </div>
    </div>
  );
}
