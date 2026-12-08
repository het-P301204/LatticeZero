"use client";

import { Archive, Database, Hourglass, Layers, RefreshCw, ScanEye, Waypoints } from "lucide-react";
import { Panel } from "@/components/lz/Panel";
import { StatusPill } from "@/components/lz/badges";
import { Stagger, StaggerItem } from "@/components/lz/motion";
import { Arrow, Meter, Tile } from "@/components/playground/visuals";

const BROKEN = [
  { name: "RSA", basis: "integer factoring" },
  { name: "Finite-field Diffie–Hellman", basis: "discrete logarithm" },
  { name: "ECDH, X25519, ECDSA, Ed25519", basis: "elliptic-curve discrete logarithm" },
];

function Shor() {
  return (
    <Panel title="Shor's algorithm" icon={Waypoints} description="The reason RSA and elliptic-curve cryptography are on the migration list." padding="lg">
      <div className="max-w-[75ch] space-y-3 text-sm leading-relaxed text-muted-foreground">
        <p>
          Shor’s algorithm solves integer factoring and discrete logarithms in polynomial time on a quantum computer. Given a cryptographically relevant quantum computer
          (CRQC), meaning one with enough reliable qubits to run it at cryptographic sizes, the schemes below stop being secure at any practical key size.
        </p>
        <p>No such machine is known to exist. This page does not predict when or whether one will; the simulator lets you choose your own assumption.</p>
      </div>
      <ul className="mt-4 grid gap-2 sm:grid-cols-3">
        {BROKEN.map((b) => (
          <li key={b.name} className="rounded-2xl border border-danger/30 bg-danger/8 p-3 text-sm">
            <p className="font-medium">{b.name}</p>
            <p className="mt-0.5 text-xs text-muted-foreground">Relies on {b.basis}. Broken by Shor given a CRQC.</p>
          </li>
        ))}
      </ul>
    </Panel>
  );
}

function Grover() {
  return (
    <Panel title="Grover's algorithm" icon={ScanEye} description="A speed-up for brute-force key search, at most quadratic." padding="lg">
      <div className="max-w-[75ch] space-y-3 text-sm leading-relaxed text-muted-foreground">
        <p>
          Grover’s algorithm finds a key among N candidates in about the square root of N steps. That halves the effective key length in an idealised count, it does not
          collapse it. Doubling the key size restores the margin, which is why AES-256 is the usual recommendation for long-lived data.
        </p>
      </div>
      <div className="mt-4 max-w-xl space-y-4">
        <Meter label="AES-128: classical key search" value={1} tone="muted" valueText="2^128 steps" />
        <Meter label="AES-128: Grover, idealised" value={0.5} tone="warning" delay={0.1} valueText="about 2^64 steps" />
        <Meter label="AES-256: Grover, idealised" value={1} tone="success" delay={0.2} valueText="about 2^128 steps" />
      </div>
      <p className="mt-3 max-w-[75ch] text-xs leading-relaxed text-muted-foreground">
        Bar length is the exponent (bits), not the step count. Idealised counts ignore practical overheads: Grover’s iterations cannot be parallelised efficiently and need
        very deep error-corrected circuits, so real attack costs are much higher than these figures.
      </p>
    </Panel>
  );
}

function Hndl() {
  return (
    <Panel title="Harvest now, decrypt later" icon={Archive} description="Why the deadline is earlier than the day a CRQC exists." padding="lg">
      <div className="flex flex-wrap items-center justify-center gap-3 rounded-3xl border border-border/60 bg-gradient-to-b from-surface-2/60 to-surface p-4 sm:p-6">
        <Tile icon={ScanEye} tone="accent" title="1. Record" sub="An adversary copies encrypted traffic today." />
        <Arrow dir="right" delay={0.2} />
        <Tile icon={Database} tone="muted" title="2. Store" sub="Storage is cheap; the data waits." delay={0.2} />
        <Arrow dir="right" delay={0.4} />
        <Tile icon={Hourglass} tone="danger" title="3. Decrypt later" sub="If a CRQC appears and the key exchange was quantum-vulnerable." delay={0.4} />
      </div>
      <p className="mt-3 max-w-[75ch] text-sm leading-relaxed text-muted-foreground">
        Recording is possible now; decryption is only possible if a CRQC exists. The risk applies to confidentiality of data captured today, not to a connection that is already over.
        Signatures are different: they can only be forged once a CRQC exists, so that risk starts later.
      </p>
    </Panel>
  );
}

const NOTES = [
  {
    icon: Hourglass,
    title: "Long-term confidentiality",
    body: "Some data has a long secrecy lifetime: medical records, identity data, trade secrets, state information. The longer the lifetime X, the earlier you need protection that does not rely on quantum-vulnerable key exchange. Short-lived data, such as a one-time code, carries little of this risk.",
  },
  {
    icon: RefreshCw,
    title: "Crypto-agility",
    body: "Being able to change algorithms through configuration instead of rewriting systems. It shortens Y, the migration time, and it protects you the next time an algorithm is weakened, quantum or not. Hybrid modes are an agility tool: you can add a post-quantum component without dropping the classical one.",
  },
  {
    icon: Layers,
    title: "Migration dependencies",
    body: "Key exchange, certificates, code signing, hardware security modules, embedded devices, vendors and libraries do not move together. Larger keys and signatures stress protocols and middleboxes. Inventory first, then order the work by data lifetime and by what each system depends on.",
  },
];

const ROWS: [string, string, string][] = [
  ["Key establishment", "ECDH, X25519, RSA key transport", "ML-KEM (FIPS 203), usually combined with X25519 in a hybrid"],
  ["Signatures", "RSA, ECDSA, Ed25519", "ML-DSA (FIPS 204), SLH-DSA (FIPS 205)"],
  ["Underlying problem", "Factoring, discrete logarithm", "Module lattices, or hash functions for SLH-DSA"],
  ["Against Shor's algorithm", "Broken given a CRQC", "No efficient quantum attack known"],
  ["Sizes", "Small keys and signatures", "Larger: ML-KEM-768 public key is 1,184 bytes vs 32 for X25519"],
  ["Track record", "Decades of analysis and deployment", "Newer: standardised in 2024, still gathering deployment experience"],
];

function Compare() {
  return (
    <Panel title="Classical and post-quantum approaches" description="Not a replacement of everything: symmetric cryptography mostly needs larger keys, public-key cryptography needs new algorithms." padding="lg">
      <div className="overflow-x-auto rounded-2xl border border-border/60">
        <table className="w-full min-w-[34rem] text-left text-sm">
          <caption className="sr-only">Classical compared with post-quantum approaches</caption>
          <thead className="bg-surface-2 text-xs text-muted-foreground uppercase">
            <tr>
              <th scope="col" className="px-4 py-2.5 font-semibold" />
              <th scope="col" className="px-4 py-2.5 font-semibold">
                Classical
              </th>
              <th scope="col" className="px-4 py-2.5 font-semibold">
                Post-quantum
              </th>
            </tr>
          </thead>
          <tbody>
            {ROWS.map(([k, a, b]) => (
              <tr key={k} className="border-t border-border/60">
                <th scope="row" className="px-4 py-2.5 font-medium">
                  {k}
                </th>
                <td className="px-4 py-2.5 text-muted-foreground">{a}</td>
                <td className="px-4 py-2.5 text-muted-foreground">{b}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="mt-3 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
        <StatusPill tone="info">Educational</StatusPill> Hybrid key exchange does not make authentication post-quantum; certificates and signatures migrate separately.
      </p>
    </Panel>
  );
}

export function ThreatSections() {
  return (
    <Stagger className="space-y-6" stagger={0.06}>
      <StaggerItem>
        <Shor />
      </StaggerItem>
      <StaggerItem>
        <Grover />
      </StaggerItem>
      <StaggerItem>
        <Hndl />
      </StaggerItem>
      <StaggerItem>
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
          {NOTES.map((n) => (
            <Panel key={n.title} title={n.title} icon={n.icon} headingAs="h3" className="h-full">
              <p className="text-sm leading-relaxed text-muted-foreground">{n.body}</p>
            </Panel>
          ))}
        </div>
      </StaggerItem>
      <StaggerItem>
        <Compare />
      </StaggerItem>
    </Stagger>
  );
}
