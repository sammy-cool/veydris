import { NextResponse } from "next/server";
import { pausedExternalOperation } from "@/lib/sonar/externalEvidence";

// Public compatibility endpoint rejects all deliveries without reading or persisting the body.
export async function POST(_req: Request) {
  return NextResponse.json(pausedExternalOperation("sonar"), { status: 409 });
}
