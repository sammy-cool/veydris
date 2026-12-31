import { beforeAll, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { AUTH_CONSTANTS } from "@/constants";
import { createSignedSessionToken } from "@/lib/auth/sessionToken";
import { prisma } from "@/lib/db/prisma";
import { CODE_PRESETS, BATCH_PRESET_FILES } from "@/lib/practiceCode";
import { SAMPLE_MANIFESTS, isPracticeManifest } from "@/lib/practiceManifest";
import { POST as single } from "@/app/api/code-analysis/route";
import { POST as batch } from "@/app/api/code-analysis/batch/route";
import { POST as audit } from "@/app/api/supply-chain/route";

const wid = AUTH_CONSTANTS.DEFAULT_WORKSPACE_ID;
let cookie: string;
beforeAll(async () => {
  const token = await createSignedSessionToken({ wid, role: "ADMIN", name: "Review", email: "review@veydris.test" });
  cookie = "veydris_session=" + token;
});
function request(route: string, data: object) {
  return new NextRequest("http://localhost/api/" + route, {
    method: "POST", headers: { cookie, "Content-Type": "application/json" }, body: JSON.stringify(data),
  });
}

it("keeps renamed exercises and mixed projects out of saved history", async () => {
  const count = await prisma.codeAnalysis.count();
  const code = CODE_PRESETS[1].code.replaceAll("\n", "\r\n");
  const responses = [
    await single(request("code-analysis", { code, fileName: "different.ts" })),
    await batch(request("code-analysis/batch", { files: [
      { path: "original.ts", content: "const qty = 3;" }, ...BATCH_PRESET_FILES,
    ] })),
  ];
  for (const response of responses) {
    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("private, no-store");
    const body = await response.json();
    expect(body).toMatchObject({ previewOnly: true, scope: { workspaceId: wid, targetId: null } });
    expect(body.report).toBeTruthy();
    expect(body).not.toHaveProperty("id");
  }
  expect(await prisma.codeAnalysis.count()).toBe(count);
});

it("keeps reformatted examples offline and refuses promotion without audit writes", async () => {
  const before = await prisma.auditLog.count();
  const manifestJson = Object.fromEntries(Object.entries(JSON.parse(SAMPLE_MANIFESTS.npm)).reverse());
  const fetcher = vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("Unexpected request"));
  try {
    for (const data of [{ manifestJson }, { ecosystem: "go", rawManifestText: SAMPLE_MANIFESTS.go.replaceAll("\n", "\r\n") },
      { ecosystem: "pypi", rawManifestText: SAMPLE_MANIFESTS.pypi.trim() }]) {
      const response = await audit(request("supply-chain", { ...data, liveOsvLookup: true }));
      expect(await response.json()).toMatchObject({ success: true, previewOnly: true });
      expect(response.headers.get("cache-control")).toContain("no-store");
      const denied = await audit(request("supply-chain", { ...data, promoteToBacklog: true }));
      expect(denied.status).toBe(400);
    }
    expect(fetcher).not.toHaveBeenCalled();
    expect(await prisma.auditLog.count()).toBe(before);
  } finally {
    fetcher.mockRestore();
  }
});

it("distinguishes edited manifests from built-in content", () => {
  const sample = JSON.parse(SAMPLE_MANIFESTS.npm);
  for (const change of [{ name: "original" }, { dependencies: {} }, { dependencies: [] },
    { dependencies: { foo: 1 } }, { name: {} }, { extra: true }]) {
    expect(isPracticeManifest({ manifestJson: { ...sample, ...change } })).toBe(false);
  }
});

it("rejects absent and blank manifests before writing audit evidence", async () => {
  const before = await prisma.auditLog.count();
  for (const ecosystem of ["go", "pypi", "npm"]) {
    for (const rawManifestText of [undefined, "", " \r\n "]) {
      const response = await audit(request("supply-chain", { ecosystem, rawManifestText }));
      expect(response.status).toBe(400);
    }
  }
  expect(await prisma.auditLog.count()).toBe(before);
});
