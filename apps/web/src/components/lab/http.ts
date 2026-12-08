import {
  ApiError,
  buildUrl,
  decodeResultHeader,
  parseContentDispositionFilename,
  toApiError,
} from "@/lib/api/client";

/*
 * Small transport helpers the shared client does not cover: multipart requests
 * that return JSON, JSON requests that return a file (PDF), and multipart upload
 * with progress via XMLHttpRequest (fetch exposes no upload progress).
 */

const NETWORK_MESSAGE = "Could not reach the LatticeZero engine. Check that the API is running, then retry.";

async function sendFetch(path: string, init: RequestInit, signal?: AbortSignal): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(buildUrl(path), { ...init, signal });
  } catch (cause) {
    if (cause instanceof DOMException && cause.name === "AbortError") throw cause;
    throw new ApiError(0, "network_error", NETWORK_MESSAGE);
  }
  if (!res.ok) throw await toApiError(res);
  return res;
}

/** POST multipart/form-data, expect a JSON body. */
export async function postFormJson<T>(path: string, form: FormData, signal?: AbortSignal): Promise<T> {
  const res = await sendFetch(path, { method: "POST", body: form, headers: { Accept: "application/json" } }, signal);
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "invalid_response", "The engine returned a response that is not valid JSON.");
  }
}

/** POST JSON, expect a binary body (for example the verification PDF). */
export async function postJsonBlob(
  path: string,
  body: unknown,
  signal?: AbortSignal,
): Promise<{ blob: Blob; filename: string | null }> {
  const res = await sendFetch(
    path,
    { method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json" } },
    signal,
  );
  return { blob: await res.blob(), filename: parseContentDispositionFilename(res.headers.get("content-disposition")) };
}

export interface UploadOptions {
  /** 0..1 while the request body is being sent. */
  onProgress?: (fraction: number) => void;
  /** Fired when the whole body was sent and the engine is working. */
  onUploaded?: () => void;
  /** Aborting calls `xhr.abort()` and rejects with an `AbortError`. */
  signal?: AbortSignal;
}

export interface UploadResult<T> {
  blob: Blob;
  result: T;
  filename: string | null;
}

/** POST multipart via XMLHttpRequest for upload progress and cancel. Mirrors `api.postForm`. */
export function uploadForm<T>(path: string, form: FormData, options: UploadOptions = {}): Promise<UploadResult<T>> {
  const { onProgress, onUploaded, signal } = options;
  return new Promise((resolve, reject) => {
    const aborted = () => new DOMException("The upload was cancelled.", "AbortError");
    if (signal?.aborted) {
      reject(aborted());
      return;
    }
    const xhr = new XMLHttpRequest();
    xhr.open("POST", buildUrl(path));
    xhr.responseType = "blob";
    const onAbort = () => xhr.abort();
    signal?.addEventListener("abort", onAbort, { once: true });
    const done = () => signal?.removeEventListener("abort", onAbort);

    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable && e.total > 0) onProgress?.(e.loaded / e.total);
    };
    xhr.upload.onload = () => {
      onProgress?.(1);
      onUploaded?.();
    };
    xhr.onabort = () => {
      done();
      reject(aborted());
    };
    xhr.onerror = () => {
      done();
      reject(new ApiError(0, "network_error", NETWORK_MESSAGE));
    };
    xhr.onload = async () => {
      done();
      const blob = xhr.response as Blob;
      if (xhr.status < 200 || xhr.status >= 300) {
        const status = xhr.status >= 400 && xhr.status <= 599 ? xhr.status : 500;
        reject(
          await toApiError(
            new Response(blob, { status, headers: { "retry-after": xhr.getResponseHeader("retry-after") ?? "" } }),
          ),
        );
        return;
      }
      try {
        resolve({
          blob,
          result: decodeResultHeader<T>(xhr.getResponseHeader("x-lz-result")),
          filename: parseContentDispositionFilename(xhr.getResponseHeader("content-disposition")),
        });
      } catch (e) {
        reject(e);
      }
    };
    xhr.send(form);
  });
}

/* ---------------------------------------------------------------- */
/* Bytes                                                             */
/* ---------------------------------------------------------------- */

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64.replace(/\s+/g, ""));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

/** Flip the lowest bit of one byte. Negative `index` counts from the end. Returns the new base64 and the absolute index. */
export function flipByte(b64: string, index: number): { b64: string; index: number } {
  const bytes = base64ToBytes(b64);
  const at = index < 0 ? bytes.length + index : index;
  const safe = Math.min(Math.max(at, 0), Math.max(bytes.length - 1, 0));
  bytes[safe] ^= 0x01;
  return { b64: bytesToBase64(bytes), index: safe };
}

/** Body of an armored block (BEGIN/END lines) as base64, or the input itself when it is already base64. */
export function armoredToBase64(text: string): string {
  const t = text.trim();
  if (!t.includes("-----BEGIN")) return t.replace(/\s+/g, "");
  return t
    .split(/\r?\n/)
    .filter((l) => l.trim() && !l.startsWith("-----") && !l.includes(":"))
    .join("")
    .replace(/\s+/g, "");
}

export function utf8Length(text: string): number {
  return new TextEncoder().encode(text).length;
}

export function stripExtension(name: string): string {
  return name.replace(/\.[^./\\]+$/, "");
}
