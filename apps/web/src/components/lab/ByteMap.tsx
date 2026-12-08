"use client";

import { Inset } from "@/components/lz/Panel";
import { StatusPill } from "@/components/lz/badges";
import { CryptoBlock } from "@/components/lz/CryptoBlock";
import { base64ByteLength, formatBytes } from "@/lib/format";
import type { FileInspectResponse } from "@/lib/api/types";
import { utf8Length } from "./http";
import { Facts, SegmentStrip, type Segment } from "./ui";

/** Build the strip segments from the non-secret header parse. Sizes not reported directly are derived and marked. */
export function byteMapSegments(info: FileInspectResponse): Segment[] {
  const salt = base64ByteLength(info.salt_b64);
  const nonce = base64ByteLength(info.nonce_b64);
  const kem = info.kem_ciphertext_size;
  const metadata = utf8Length(JSON.stringify(info.metadata));
  const prefix = Math.max(info.header_size - salt - nonce - kem - metadata, 0);
  return [
    {
      id: "prefix",
      label: "Magic, version, ids, lengths",
      bytes: prefix,
      approx: true,
      description: (
        <>
          The fixed start of the header: magic bytes that mark a LatticeZero file, a format version ({info.version}),
          algorithm identifiers ({info.algorithm}, {info.kdf}, {info.aead}) and the length of every variable field that
          follows. The engine does not report these sizes individually, so this is the header size minus the fields
          measured below.
        </>
      ),
    },
    {
      id: "salt",
      label: "Salt",
      bytes: salt,
      description: "Random HKDF salt. It makes the derived file key unique even if the KEM secret were ever repeated.",
    },
    {
      id: "nonce",
      label: "Nonce",
      bytes: nonce,
      description: "The AES-GCM nonce for the payload. Public, and unique for this file.",
    },
    {
      id: "kem",
      label: "KEM ciphertext",
      bytes: kem,
      description: `The ${info.algorithm} ciphertext. Only the holder of the private key can turn it back into the file key.`,
    },
    {
      id: "metadata",
      label: "Metadata",
      bytes: metadata,
      approx: true,
      description:
        "A small record such as type and creation time. Its size is estimated from the parsed JSON. The original file name is inside the encrypted payload, not here.",
    },
    {
      id: "payload",
      label: "Payload and tag",
      bytes: info.payload_size,
      description: "The encrypted file contents followed by the 16-byte AES-GCM authentication tag. Any changed byte makes decryption fail.",
    },
  ];
}

/** Annotated, proportional map of a `.lzero` file's structure with the parsed header fields. */
export function ByteMap({ info }: { info: FileInspectResponse }) {
  const segments = byteMapSegments(info);
  return (
    <div className="space-y-5">
      <Inset className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <StatusPill tone="info">Header parsed without a key</StatusPill>
          <span className="text-sm text-muted-foreground">
            Header {formatBytes(info.header_size)} + payload {formatBytes(info.payload_size)} = {formatBytes(info.total_size)}
          </span>
        </div>
        <Facts
          items={[
            { label: "Format version", value: String(info.version) },
            { label: "KEM", value: info.algorithm },
            { label: "Key derivation", value: info.kdf },
            { label: "Cipher", value: info.aead },
          ]}
        />
        <SegmentStrip segments={segments} ariaLabel="Byte map of the .lzero file" />
      </Inset>
      <CryptoBlock label="Metadata (JSON)" value={JSON.stringify(info.metadata, null, 2)} format="text" collapseAfterLines={8} />
    </div>
  );
}
