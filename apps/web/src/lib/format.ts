/** Formatting helpers. Numbers are shown exactly as measured; nothing is rounded for effect. */

const intFmt = new Intl.NumberFormat("en-US");

/** `1088` becomes `"1,088 B"`. */
export function formatBytes(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "—";
  return `${intFmt.format(Math.round(n))} B`;
}

/** Human-scaled size for large payloads: `26214400` becomes `"25.0 MiB"`. */
export function formatBytesHuman(n: number | null | undefined): string {
  if (n === null || n === undefined || !Number.isFinite(n)) return "—";
  if (n < 1024) return `${intFmt.format(n)} B`;
  const units = ["KiB", "MiB", "GiB"];
  let value = n / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i++;
  }
  return `${value.toFixed(value >= 100 ? 0 : value >= 10 ? 1 : 2)} ${units[i]}`;
}

/** Number with thousands separators. */
export function formatInt(n: number | null | undefined): string {
  return n === null || n === undefined || !Number.isFinite(n) ? "—" : intFmt.format(n);
}

/**
 * Milliseconds to 3 significant digits: `0.14213` becomes `"0.142 ms"`,
 * `12.345` becomes `"12.3 ms"`, `1234.5` becomes `"1,235 ms"`.
 */
export function formatMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return "—";
  if (ms === 0) return "0 ms";
  const abs = Math.abs(ms);
  if (abs >= 1000) return `${intFmt.format(Math.round(ms))} ms`;
  const rounded = Number(ms.toPrecision(3));
  if (abs < 0.001) return `${rounded.toFixed(6).replace(/0+$/, "")} ms`;
  const decimals = abs >= 100 ? 0 : abs >= 10 ? 1 : abs >= 1 ? 2 : 3;
  return `${rounded.toFixed(decimals)} ms`;
}

/** Standard base64 to lowercase hex. */
export function base64ToHex(b64: string): string {
  const binary = atob(b64.replace(/\s+/g, ""));
  let out = "";
  for (let i = 0; i < binary.length; i++) out += binary.charCodeAt(i).toString(16).padStart(2, "0");
  return out;
}

/** Hex to standard base64. Throws on invalid input. */
export function hexToBase64(hex: string): string {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) throw new Error("Invalid hex string");
  let binary = "";
  for (let i = 0; i < clean.length; i += 2) binary += String.fromCharCode(parseInt(clean.slice(i, i + 2), 16));
  return btoa(binary);
}

/** Decoded byte length of a base64 string (without decoding it). */
export function base64ByteLength(b64: string): number {
  const clean = b64.replace(/\s+/g, "");
  const padding = clean.endsWith("==") ? 2 : clean.endsWith("=") ? 1 : 0;
  return Math.floor((clean.length * 3) / 4) - padding;
}

/** Group hex into space-separated chunks: `groupHex("abcd")` becomes `"ab cd"`. */
export function groupHex(hex: string, bytesPerGroup = 1): string {
  const re = new RegExp(`.{1,${bytesPerGroup * 2}}`, "g");
  return (hex.match(re) ?? []).join(" ");
}

function toDate(value: string | Date | null | undefined): Date | null {
  if (!value) return null;
  const d = value instanceof Date ? value : new Date(value);
  return Number.isNaN(d.getTime()) ? null : d;
}

/** ISO timestamp to `"4 Mar 2026, 10:15"` in the user's locale and timezone. */
export function formatDateTime(value: string | Date | null | undefined): string {
  const d = toDate(value);
  if (!d) return "—";
  return new Intl.DateTimeFormat("en-GB", { dateStyle: "medium", timeStyle: "short" }).format(d);
}

export function formatDate(value: string | Date | null | undefined): string {
  const d = toDate(value);
  if (!d) return "—";
  return new Intl.DateTimeFormat("en-GB", { dateStyle: "medium" }).format(d);
}

/** Relative time such as "3 minutes ago"; falls back to the date after 30 days. */
export function formatRelative(value: string | Date | null | undefined, now: Date = new Date()): string {
  const d = toDate(value);
  if (!d) return "—";
  const seconds = Math.round((d.getTime() - now.getTime()) / 1000);
  const abs = Math.abs(seconds);
  const rtf = new Intl.RelativeTimeFormat("en", { numeric: "auto" });
  if (abs < 45) return rtf.format(0, "second");
  if (abs < 2700) return rtf.format(Math.round(seconds / 60), "minute");
  if (abs < 79200) return rtf.format(Math.round(seconds / 3600), "hour");
  if (abs < 2592000) return rtf.format(Math.round(seconds / 86400), "day");
  return formatDate(d);
}

/** Percent from a 0..100 value, or a 0..1 fraction when `scale` is 1. */
export function formatPercent(value: number | null | undefined, scale: 1 | 100 = 100): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return "—";
  return `${Math.round(scale === 1 ? value * 100 : value)}%`;
}
