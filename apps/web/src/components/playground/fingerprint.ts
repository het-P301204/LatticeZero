/** Deterministic visual helpers: fingerprint glyphs and coefficient tones. No cryptography here. */

/** FNV-1a, 32-bit. Only used to seed pictures. */
export function hash32(text: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

/** Small seeded PRNG returning values in [0, 1). */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export interface Glyph {
  /** 25 cells, row-major, mirrored left to right (an identicon). */
  cells: boolean[];
  /** 0 = violet end, 1 = cyan end of the brand gradient. */
  tone: number;
}

/** Turn a hex fingerprint into a 5x5 mirrored glyph. The same hex always gives the same glyph. */
export function glyphFromHex(hex: string): Glyph {
  const clean = hex.toLowerCase().replace(/[^0-9a-f]/g, "");
  const nibbles = clean.length ? clean : "0";
  const nib = (i: number) => parseInt(nibbles[i % nibbles.length], 16);
  const half: boolean[] = [];
  for (let i = 0; i < 15; i++) half.push(((nib(i >> 2) >> (i & 3)) & 1) === 1);
  const cells: boolean[] = [];
  for (let r = 0; r < 5; r++) {
    for (let c = 0; c < 5; c++) {
      const src = c < 3 ? c : 4 - c;
      cells.push(half[r * 3 + src]);
    }
  }
  const tone = (nib(0) * 16 + nib(1)) / 255;
  return { cells, tone };
}

/** Pseudo-random tone for one coefficient cell of the lattice picture. */
export function coeffTone(seed: number, index: number): number {
  return mulberry32(seed ^ Math.imul(index + 1, 0x9e3779b1))();
}

/** `toneColor(0)` is violet, `toneColor(1)` is cyan: the brand gradient as a CSS colour. */
export function toneColor(t: number): string {
  const pct = Math.round(Math.min(1, Math.max(0, t)) * 100);
  return `color-mix(in oklab, var(--accent) ${pct}%, var(--primary))`;
}

/** First `bytes` bytes of a hex string with an ellipsis, for display. */
export function truncHex(hex: string, bytes = 32): string {
  return hex.length > bytes * 2 ? `${hex.slice(0, bytes * 2)}…` : hex;
}
