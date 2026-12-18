"use client";

import { useEffect, useRef, useState } from "react";
import { watchK6Recording, type K6FileSource, type LiveK6Snapshot, type LiveK6Update, type TimelineWindowSeconds } from "@/lib/stress/k6Timeline";

type PickerWindow = Window & { showOpenFilePicker?: (options: { multiple: boolean; types: { description: string; accept: Record<string, string[]> }[] }) => Promise<K6FileSource[]> };
type WatchStatus = "idle" | "choosing" | "watching" | "retrying" | "stopped";

export function useK6RecordingWatch() {
  const [status, setStatus] = useState<WatchStatus>("idle");
  const [snapshot, setSnapshot] = useState<LiveK6Snapshot | null>(null);
  const [message, setMessage] = useState("");
  const generation = useRef(0);
  const stopRef = useRef<(() => void) | null>(null);

  useEffect(() => () => {
    generation.current += 1;
    stopRef.current?.();
  }, []);

  function stop() {
    generation.current += 1;
    stopRef.current?.();
    stopRef.current = null;
    setStatus("stopped");
    setMessage("Watch stopped. Any displayed snapshot is historical.");
  }

  function clear() {
    stop();
    setSnapshot(null);
    setStatus("idle");
    setMessage("");
  }

  function receive(update: LiveK6Update) {
    if (update.kind === "snapshot") {
      setSnapshot(update.snapshot);
      setStatus("watching");
      setMessage("");
    } else {
      if (update.kind === "stopped") stopRef.current = null;
      setStatus(update.kind === "retry" ? "retrying" : "stopped");
      setMessage(update.message);
    }
  }

  async function open(seconds: TimelineWindowSeconds) {
    clear();
    const picker = window as PickerWindow;
    if (!picker.isSecureContext || !picker.showOpenFilePicker) {
      setMessage("Local file watching is unavailable in this browser. Use the recording import instead.");
      return;
    }
    const request = generation.current;
    setStatus("choosing");
    try {
      const [source] = await picker.showOpenFilePicker({ multiple: false, types: [{ description: "k6 JSON recording", accept: { "application/json": [".json", ".jsonl", ".ndjson"] } }] });
      if (request !== generation.current) return;
      if (!source) { setStatus("idle"); return; }
      setStatus("watching");
      stopRef.current = watchK6Recording(source, seconds, (update) => {
        if (request === generation.current) receive(update);
      });
    } catch (cause) {
      if (request !== generation.current) return;
      setStatus("idle");
      if (!(cause instanceof Error && cause.name === "AbortError")) setMessage("Could not open the recording. Check browser permissions or use the recording import.");
    }
  }

  return { status, snapshot, message, open, stop, clear };
}
