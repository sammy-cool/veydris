// @vitest-environment jsdom

import { Blob as NodeBlob } from "node:buffer";
import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { useK6RecordingWatch } from "@/components/stress/useK6RecordingWatch";
import { LIVE_K6_POLL_MS, type K6FileSource } from "@/lib/stress/k6Timeline";

const point = (value: number) =>
  JSON.stringify({ type: "Point", metric: "http_reqs", data: { time: "2026-01-01T00:00:01Z", value } }) + "\n";

function recording(text: string) {
  return new NodeBlob([text]) as Blob;
}

function picker(result: K6FileSource[] | Promise<K6FileSource[]>) {
  const choose = vi.fn(() => Promise.resolve(result));
  vi.stubGlobal("showOpenFilePicker", choose);
  return choose;
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal("isSecureContext", true);
  vi.stubGlobal("showOpenFilePicker", undefined);
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

it("explains the import fallback when the local file picker is unavailable", async () => {
  const { result } = renderHook(useK6RecordingWatch);
  await act(async () => result.current.open(10));
  expect(result.current).toMatchObject({ status: "idle", snapshot: null, message: expect.stringContaining("Use the recording import") });
});

it.each(["AbortError", "NotAllowedError"])("returns to idle when the picker rejects with %s", async (reason) => {
  vi.stubGlobal("showOpenFilePicker", vi.fn(async () => { throw new DOMException(reason, reason); }));
  const { result } = renderHook(useK6RecordingWatch);
  await act(async () => result.current.open(10));
  expect(result.current).toMatchObject({
    status: "idle", snapshot: null, message: reason === "AbortError" ? "" : expect.stringContaining("browser permissions"),
  });
  expect(vi.getTimerCount()).toBe(0);
});

it("goes back to idle if the user selection returns no handle", async () => {
  picker([]);
  const { result } = renderHook(useK6RecordingWatch);
  await act(async () => result.current.open(10));
  expect(result.current).toMatchObject({ status: "idle", snapshot: null, message: "" });
  expect(vi.getTimerCount()).toBe(0);
});

it("keeps historic evidence on stop, then clears it and cancels the refresh timer", async () => {
  const getFile = vi.fn(async () => recording(point(2) + '{"type":'));
  const choose = picker([{ getFile }]);
  const { result } = renderHook(useK6RecordingWatch);
  await act(async () => result.current.open(10));
  expect(result.current).toMatchObject({ status: "watching", snapshot: { pendingBytes: 8 } });
  expect(result.current.snapshot?.timeline?.windows[0].requests).toBe(2);
  expect(choose).toHaveBeenCalledWith(expect.objectContaining({ multiple: false }));
  act(() => result.current.stop());
  expect(result.current).toMatchObject({ status: "stopped", message: expect.stringContaining("historical") });
  expect(result.current.snapshot?.timeline?.windows[0].requests).toBe(2);
  await act(() => vi.advanceTimersByTimeAsync(LIVE_K6_POLL_MS));
  expect(getFile).toHaveBeenCalledOnce();
  act(() => result.current.clear());
  expect(result.current).toMatchObject({ status: "idle", snapshot: null, message: "" });
});

it("keeps the last snapshot during a write race and stops if a new recording replaces the file", async () => {
  const data = point(2) + point(3);
  const last = recording(data);
  const getFile = vi.fn<() => Promise<Blob>>()
    .mockResolvedValueOnce(last)
    .mockRejectedValueOnce(new DOMException("File being written", "NotReadableError"))
    .mockResolvedValueOnce(recording(data + point(4)))
    .mockResolvedValueOnce(recording(""));
  picker([{ getFile }]);
  const { result } = renderHook(useK6RecordingWatch);
  await act(async () => result.current.open(10));
  const initial = result.current.snapshot;
  await act(() => vi.advanceTimersByTimeAsync(LIVE_K6_POLL_MS));
  expect(result.current.status).toBe("retrying");
  expect(result.current.snapshot).toBe(initial);
  await act(() => vi.advanceTimersByTimeAsync(LIVE_K6_POLL_MS));
  expect(result.current).toMatchObject({ status: "watching", message: "" });
  const refreshed = result.current.snapshot;
  expect(refreshed?.timeline?.windows[0].requests).toBe(9);
  await act(() => vi.advanceTimersByTimeAsync(LIVE_K6_POLL_MS));
  expect(result.current).toMatchObject({ status: "stopped", message: expect.stringContaining("recording shrank") });
  expect(result.current.snapshot).toBe(refreshed);
  expect(vi.getTimerCount()).toBe(0);
});

it("ignores the previous picker after the watch is cleared while selection is pending", async () => {
  const selection = Promise.withResolvers<K6FileSource[]>();
  const getFile = vi.fn(async () => recording(point(2)));
  picker(selection.promise);
  const { result } = renderHook(useK6RecordingWatch);
  let opening!: Promise<void>;
  act(() => { opening = result.current.open(10); });
  expect(result.current.status).toBe("choosing");
  act(() => result.current.clear());
  await act(async () => {
    selection.resolve([{ getFile }]);
    await opening;
  });
  expect(getFile).not.toHaveBeenCalled();
  expect(result.current).toMatchObject({ status: "idle", snapshot: null });
});
