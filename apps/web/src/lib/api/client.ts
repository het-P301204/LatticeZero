import type { ApiErrorBody, ApiErrorCode, FormResult } from "./types";

export const API_BASE = "/api/v1";

/** Error thrown for every failed API call. `status` is 0 when the network request itself failed. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: ApiErrorCode | (string & {});
  readonly details?: Record<string, unknown>;
  /** Seconds to wait before retrying (from `Retry-After`, rate limiting). */
  readonly retryAfter?: number;

  constructor(
    status: number,
    code: ApiErrorCode | (string & {}),
    message: string,
    options?: { details?: Record<string, unknown>; retryAfter?: number },
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = options?.details;
    this.retryAfter = options?.retryAfter;
  }
}

export function isApiError(value: unknown): value is ApiError {
  return value instanceof ApiError;
}

type Query = Record<string, string | number | boolean | null | undefined>;

export interface RequestOptions {
  /** Query-string parameters; `null`/`undefined` values are omitted. */
  params?: Query;
  signal?: AbortSignal;
}

export function buildUrl(path: string, params?: Query): string {
  const base = path.startsWith("/") ? `${API_BASE}${path}` : `${API_BASE}/${path}`;
  if (!params) return base;
  const qs = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== null && value !== undefined) qs.set(key, String(value));
  }
  const s = qs.toString();
  return s ? `${base}?${s}` : base;
}

function codeForStatus(status: number): ApiErrorCode {
  switch (status) {
    case 404:
      return "not_found";
    case 413:
      return "payload_too_large";
    case 422:
      return "validation_error";
    case 429:
      return "rate_limited";
    case 503:
      return "engine_unavailable";
    default:
      return "unknown_error";
  }
}

/** Turn a non-2xx response into an `ApiError`, reading the `{error: {...}}` JSON body when present. */
export async function toApiError(res: Response): Promise<ApiError> {
  const retryHeader = res.headers.get("retry-after");
  const retryAfter = retryHeader && Number.isFinite(Number(retryHeader)) ? Number(retryHeader) : undefined;
  let body: Partial<ApiErrorBody> | null = null;
  try {
    body = (await res.json()) as Partial<ApiErrorBody>;
  } catch {
    body = null;
  }
  const err = body?.error;
  if (err && typeof err.code === "string" && typeof err.message === "string") {
    return new ApiError(res.status, err.code, err.message, { details: err.details, retryAfter });
  }
  const fallback =
    res.status >= 500
      ? "The LatticeZero engine returned an error. Check that the API is running and try again."
      : `The request failed with status ${res.status}.`;
  return new ApiError(res.status, codeForStatus(res.status), fallback, { retryAfter });
}

async function send(path: string, init: RequestInit, options?: RequestOptions): Promise<Response> {
  let res: Response;
  try {
    res = await fetch(buildUrl(path, options?.params), { ...init, signal: options?.signal });
  } catch (cause) {
    if (cause instanceof DOMException && cause.name === "AbortError") throw cause;
    throw new ApiError(
      0,
      "network_error",
      "Could not reach the LatticeZero engine. Check that the API is running, then retry.",
    );
  }
  if (!res.ok) throw await toApiError(res);
  return res;
}

async function json<T>(method: string, path: string, body: unknown, options?: RequestOptions): Promise<T> {
  const init: RequestInit = {
    method,
    headers: {
      Accept: "application/json",
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  };
  const res = await send(path, init, options);
  if (res.status === 204) return undefined as T;
  try {
    return (await res.json()) as T;
  } catch {
    throw new ApiError(res.status, "invalid_response", "The engine returned a response that is not valid JSON.");
  }
}

/** Decode the base64 JSON `X-LZ-Result` header (UTF-8 safe). */
export function decodeResultHeader<T>(value: string | null): T {
  if (!value) {
    throw new ApiError(200, "invalid_response", "The engine response is missing its result header.");
  }
  try {
    const binary = atob(value.trim());
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes)) as T;
  } catch {
    throw new ApiError(200, "invalid_response", "The engine result header could not be decoded.");
  }
}

/** Extract the filename from a `Content-Disposition` header (RFC 5987 `filename*` preferred). */
export function parseContentDispositionFilename(value: string | null): string | null {
  if (!value) return null;
  const star = /filename\*\s*=\s*([^']*)'[^']*'([^;]+)/i.exec(value);
  if (star) {
    try {
      return decodeURIComponent(star[2].trim());
    } catch {
      /* fall through to plain filename */
    }
  }
  const quoted = /filename\s*=\s*"((?:[^"\\]|\\.)*)"/i.exec(value);
  if (quoted) return quoted[1].replace(/\\(.)/g, "$1");
  const bare = /filename\s*=\s*([^;]+)/i.exec(value);
  return bare ? bare[1].trim() : null;
}

/**
 * Typed same-origin client for `/api/v1`. All methods reject with `ApiError`
 * (or a DOM `AbortError` when the caller aborts).
 */
export const api = {
  get: <T>(path: string, options?: RequestOptions) => json<T>("GET", path, undefined, options),
  post: <T>(path: string, body?: unknown, options?: RequestOptions) => json<T>("POST", path, body, options),
  put: <T>(path: string, body?: unknown, options?: RequestOptions) => json<T>("PUT", path, body, options),
  del: <T>(path: string, options?: RequestOptions) => json<T>("DELETE", path, undefined, options),

  /**
   * POST multipart/form-data to an endpoint that answers with a binary body and
   * an `X-LZ-Result` header (file encrypt / decrypt).
   */
  async postForm<T>(path: string, form: FormData, options?: RequestOptions): Promise<FormResult<T>> {
    const res = await send(path, { method: "POST", body: form }, options);
    const result = decodeResultHeader<T>(res.headers.get("x-lz-result"));
    const filename = parseContentDispositionFilename(res.headers.get("content-disposition"));
    return { blob: await res.blob(), result, filename };
  },

  /** GET a binary resource (report PDFs, exports) with its suggested filename. */
  async getBlob(path: string, options?: RequestOptions): Promise<{ blob: Blob; filename: string | null }> {
    const res = await send(path, { method: "GET" }, options);
    return {
      blob: await res.blob(),
      filename: parseContentDispositionFilename(res.headers.get("content-disposition")),
    };
  },
};

export type Api = typeof api;
