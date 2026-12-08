import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, decodeResultHeader, parseContentDispositionFilename } from "./client";

function jsonResponse(body: unknown, init: ResponseInit = {}) {
  return new Response(JSON.stringify(body), {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
}

function b64json(value: unknown) {
  return btoa(String.fromCharCode(...new TextEncoder().encode(JSON.stringify(value))));
}

afterEach(() => vi.unstubAllGlobals());

describe("api error mapping", () => {
  it("maps the {error:{code,message}} body to ApiError", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValue(
          jsonResponse({ error: { code: "authentication_failed", message: "Authentication failed." } }, { status: 400 }),
        ),
    );
    const err = await api.post("/encryption/decrypt", {}).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 400, code: "authentication_failed", message: "Authentication failed." });
  });

  it("falls back to a status-derived code when the body is not JSON", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response("<html>bad gateway</html>", { status: 503 })));
    const err = await api.get("/capabilities").catch((e: unknown) => e);
    expect(err).toMatchObject({ status: 503, code: "engine_unavailable" });
  });

  it("reads Retry-After on rate limiting", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        jsonResponse(
          { error: { code: "rate_limited", message: "Slow down." } },
          { status: 429, headers: { "Retry-After": "12" } },
        ),
      ),
    );
    const err = (await api.post("/scans", {}).catch((e: unknown) => e)) as ApiError;
    expect(err.retryAfter).toBe(12);
  });

  it("reports network failures with status 0", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new TypeError("fetch failed")));
    const err = await api.get("/health").catch((e: unknown) => e);
    expect(err).toMatchObject({ status: 0, code: "network_error" });
  });

  it("returns undefined for 204 and builds query strings", async () => {
    const fetchMock = vi.fn().mockImplementation(async () => new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);
    await expect(api.del("/scans/abc")).resolves.toBeUndefined();
    await api.get("/scans", { params: { limit: 20, offset: 0, q: undefined } });
    expect(fetchMock.mock.calls[1][0]).toBe("/api/v1/scans?limit=20&offset=0");
  });
});

describe("X-LZ-Result and Content-Disposition", () => {
  it("decodes the base64 JSON header, including non-ASCII", () => {
    const value = { algorithm: "ML-KEM-768", original_name: "résumé.pdf", timing_ms: { total: 0.2 } };
    expect(decodeResultHeader(b64json(value))).toEqual(value);
  });

  it("throws a typed error for missing or corrupt headers", () => {
    expect(() => decodeResultHeader(null)).toThrow(ApiError);
    expect(() => decodeResultHeader("%%%not-base64%%%")).toThrow(ApiError);
  });

  it("parses filenames", () => {
    expect(parseContentDispositionFilename('attachment; filename="notes.txt.lzero"')).toBe("notes.txt.lzero");
    expect(parseContentDispositionFilename("attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.lzero")).toBe(
      "résumé.lzero",
    );
    expect(parseContentDispositionFilename(null)).toBeNull();
  });

  it("postForm returns blob, decoded result and filename", async () => {
    const result = { algorithm: "ML-KEM-768", original_name: "a.txt", package_size: 1300 };
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue(
        new Response(new Uint8Array([1, 2, 3]), {
          headers: {
            "X-LZ-Result": b64json(result),
            "Content-Disposition": 'attachment; filename="a.txt.lzero"',
          },
        }),
      ),
    );
    const out = await api.postForm<typeof result>("/files/encrypt", new FormData());
    expect(out.result).toEqual(result);
    expect(out.filename).toBe("a.txt.lzero");
    expect(out.blob.size).toBe(3);
  });

  it("postForm surfaces JSON errors from the engine", async () => {
    vi.stubGlobal(
      "fetch",
      vi
        .fn()
        .mockResolvedValue(
          jsonResponse({ error: { code: "payload_too_large", message: "File is too large." } }, { status: 413 }),
        ),
    );
    await expect(api.postForm("/files/encrypt", new FormData())).rejects.toMatchObject({
      code: "payload_too_large",
      status: 413,
    });
  });
});
