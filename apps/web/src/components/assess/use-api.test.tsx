import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api } from "@/lib/api/client";
import { useQuery } from "./use-api";

const poll = (d: { status: string }) => (d.status === "running" ? 1000 : null);

describe("useQuery polling retries", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it("retries a transient failure and keeps polling", async () => {
    const get = vi
      .spyOn(api, "get")
      .mockResolvedValueOnce({ status: "running" })
      .mockRejectedValueOnce(new ApiError(503, "engine_unavailable", "down"))
      .mockResolvedValue({ status: "completed" });
    const { result } = renderHook(() => useQuery<{ status: string }>("/scans/1", undefined, poll));
    await act(async () => {});
    expect(result.current.data?.status).toBe("running");
    await act(async () => vi.advanceTimersByTimeAsync(1000));
    expect(result.current.error).toBeNull();
    await act(async () => vi.advanceTimersByTimeAsync(2000));
    expect(result.current.data?.status).toBe("completed");
    expect(get).toHaveBeenCalledTimes(3);
  });

  it("stops immediately on a non-transient error", async () => {
    const get = vi.spyOn(api, "get").mockRejectedValue(new ApiError(404, "not_found", "gone"));
    const { result } = renderHook(() => useQuery<{ status: string }>("/scans/1", undefined, poll));
    await act(async () => {});
    expect(result.current.error).toBeInstanceOf(ApiError);
    await act(async () => vi.advanceTimersByTimeAsync(20000));
    expect(get).toHaveBeenCalledTimes(1);
  });

  it("shows the error after the retries are exhausted", async () => {
    const get = vi.spyOn(api, "get").mockRejectedValue(new ApiError(429, "rate_limited", "slow", { retryAfter: 1 }));
    const { result } = renderHook(() => useQuery<{ status: string }>("/scans/1", undefined, poll));
    await act(async () => {});
    expect(result.current.error).toBeNull();
    await act(async () => vi.advanceTimersByTimeAsync(3000));
    expect(get).toHaveBeenCalledTimes(4);
    expect(result.current.error).toBeInstanceOf(ApiError);
  });
});
