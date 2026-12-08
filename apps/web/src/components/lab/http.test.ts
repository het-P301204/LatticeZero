import { afterEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "@/lib/api/client";
import { armoredToBase64, base64ToBytes, bytesToBase64, flipByte, uploadForm, utf8Length } from "./http";

describe("byte helpers", () => {
  it("round-trips base64", () => {
    const bytes = Uint8Array.from([0, 1, 2, 254, 255]);
    expect(Array.from(base64ToBytes(bytesToBase64(bytes)))).toEqual([0, 1, 2, 254, 255]);
  });

  it("flips exactly one bit of one byte", () => {
    const original = bytesToBase64(Uint8Array.from([10, 20, 30, 40]));
    const { b64, index } = flipByte(original, -1);
    expect(index).toBe(3);
    expect(Array.from(base64ToBytes(b64))).toEqual([10, 20, 30, 41]);
  });

  it("clamps the index into range", () => {
    const original = bytesToBase64(Uint8Array.from([1, 2]));
    expect(flipByte(original, 99).index).toBe(1);
    expect(flipByte(original, -99).index).toBe(0);
  });

  it("extracts the body of an armored block and passes plain base64 through", () => {
    const armored = "-----BEGIN LATTICEZERO MESSAGE-----\nQUJD\nREVG\n-----END LATTICEZERO MESSAGE-----";
    expect(armoredToBase64(armored)).toBe("QUJDREVG");
    expect(armoredToBase64("QUJD REVG\n")).toBe("QUJDREVG");
  });

  it("counts UTF-8 bytes, not characters", () => {
    expect(utf8Length("abc")).toBe(3);
    expect(utf8Length("é")).toBe(2);
  });
});

/** Minimal XMLHttpRequest stand-in that lets a test drive progress, completion and abort. */
class FakeXhr {
  static last: FakeXhr;
  upload: { onprogress?: (e: unknown) => void; onload?: () => void } = {};
  onload?: () => void;
  onerror?: () => void;
  onabort?: () => void;
  responseType = "";
  response: Blob | null = null;
  status = 0;
  aborted = false;
  sent: unknown = null;
  headers: Record<string, string> = {};
  constructor() {
    FakeXhr.last = this;
  }
  open() {}
  send(body: unknown) {
    this.sent = body;
  }
  abort() {
    this.aborted = true;
    this.onabort?.();
  }
  getResponseHeader(name: string) {
    return this.headers[name.toLowerCase()] ?? null;
  }
}

describe("uploadForm", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("reports upload progress and resolves with the decoded result header", async () => {
    vi.stubGlobal("XMLHttpRequest", FakeXhr);
    const progress: number[] = [];
    const uploaded = vi.fn();
    const p = uploadForm<{ ok: boolean }>("/files/encrypt", new FormData(), { onProgress: (f) => progress.push(f), onUploaded: uploaded });
    const x = FakeXhr.last;
    x.upload.onprogress?.({ lengthComputable: true, loaded: 25, total: 100 });
    x.upload.onload?.();
    x.status = 200;
    x.response = new Blob(["pkg"]);
    x.headers = { "x-lz-result": btoa(JSON.stringify({ ok: true })), "content-disposition": 'attachment; filename="a.txt.lzero"' };
    x.onload?.();
    const out = await p;
    expect(progress).toEqual([0.25, 1]);
    expect(uploaded).toHaveBeenCalledOnce();
    expect(out.result).toEqual({ ok: true });
    expect(out.filename).toBe("a.txt.lzero");
  });

  it("cancels with xhr.abort() and rejects with an AbortError", async () => {
    vi.stubGlobal("XMLHttpRequest", FakeXhr);
    const controller = new AbortController();
    const p = uploadForm("/files/encrypt", new FormData(), { signal: controller.signal });
    controller.abort();
    await expect(p).rejects.toMatchObject({ name: "AbortError" });
    expect(FakeXhr.last.aborted).toBe(true);
  });

  it("turns an error body into an ApiError with retry-after", async () => {
    vi.stubGlobal("XMLHttpRequest", FakeXhr);
    const p = uploadForm("/files/decrypt", new FormData());
    const x = FakeXhr.last;
    x.status = 429;
    x.response = new Blob([JSON.stringify({ error: { code: "rate_limited", message: "Slow down" } })]);
    x.headers = { "retry-after": "7" };
    await x.onload?.();
    const err = await p.catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ code: "rate_limited", retryAfter: 7 });
  });
});
