/**
 * Real AES-256-GCM and SHA-256 through the browser's WebCrypto. No primitive is implemented here.
 * Used only by the playground's teaching widgets, never for user data.
 */

export function hasWebCrypto(): boolean {
  return typeof globalThis.crypto !== "undefined" && typeof globalThis.crypto.subtle !== "undefined";
}

export function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return toHex(new Uint8Array(digest));
}

export interface AesDemoBox {
  key: CryptoKey;
  nonce: Uint8Array<ArrayBuffer>;
  ciphertext: Uint8Array<ArrayBuffer>;
  tag: Uint8Array<ArrayBuffer>;
}

const TAG_BYTES = 16;

/** Encrypt with a fresh random key and 12-byte nonce. WebCrypto returns ciphertext followed by the tag. */
export async function encryptDemo(text: string): Promise<AesDemoBox> {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, tagLength: TAG_BYTES * 8 }, key, new TextEncoder().encode(text)));
  const split = sealed.length - TAG_BYTES;
  return { key, nonce, ciphertext: sealed.slice(0, split), tag: sealed.slice(split) };
}

export type FlipTarget = "nonce" | "ciphertext" | "tag";
/** Set of flipped bytes, keyed `nonce:3`, `ciphertext:0`, `tag:15`. */
export type Flips = Readonly<Record<string, true>>;

export function flipKey(target: FlipTarget, index: number): string {
  return `${target}:${index}`;
}

/** Copy `bytes` with the lowest bit of each flipped byte inverted. */
export function applyFlips(bytes: Uint8Array<ArrayBuffer>, target: FlipTarget, flips: Flips): Uint8Array<ArrayBuffer> {
  const out = bytes.slice();
  for (let i = 0; i < out.length; i++) if (flips[flipKey(target, i)]) out[i] ^= 1;
  return out;
}

export type DecryptVerdict = { ok: true; plaintext: string } | { ok: false };

/** Try to open the box with (possibly altered) parts. AES-GCM refuses to release anything if the tag is wrong. */
export async function decryptDemo(box: AesDemoBox, flips: Flips): Promise<DecryptVerdict> {
  const nonce = applyFlips(box.nonce, "nonce", flips);
  const ct = applyFlips(box.ciphertext, "ciphertext", flips);
  const tag = applyFlips(box.tag, "tag", flips);
  const sealed = new Uint8Array(ct.length + tag.length);
  sealed.set(ct);
  sealed.set(tag, ct.length);
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, tagLength: TAG_BYTES * 8 }, box.key, sealed);
    return { ok: true, plaintext: new TextDecoder().decode(plain) };
  } catch {
    return { ok: false };
  }
}
