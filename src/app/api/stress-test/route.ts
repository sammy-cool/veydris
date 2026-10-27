import { NextResponse } from "next/server";
import { loadGenerator } from "@/lib/stress/loadGenerator";

export async function POST(req: Request) {
  try {
    const body = await req.json();
    const { targetUrl, concurrency = 20, durationSec = 5, mockMode = true, wafEvasion = false } = body;

    if (!targetUrl) {
      return NextResponse.json({ error: "targetUrl is required" }, { status: 400 });
    }

    const result = await loadGenerator.execute({
      targetUrl,
      concurrency: Number(concurrency),
      durationSec: Number(durationSec),
      mockMode: Boolean(mockMode),
      wafEvasion: Boolean(wafEvasion),
    });

    return NextResponse.json(result);
  } catch (error: unknown) {
    return NextResponse.json(
      { error: "Stress test execution failed", details: (error as Error).message },
      { status: 500 }
    );
  }
}
