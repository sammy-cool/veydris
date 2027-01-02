import { expect, test } from "@playwright/test";

test("strict health exposes a full build revision or explicit unknown status", async ({ request }) => {
  const response = await request.get("/api/health?strict=true");
  await expect(response).toBeOK();
  const health = await response.json();
  expect(health.status).toBe("healthy");
  expect(health.database.status).toBe("connected");
  if (health.buildRevision !== null) expect(health.buildRevision).toMatch(/^[a-f0-9]{40}$/);
  if (process.env.VEYDRIS_TEST_EXPECTED_REVISION) {
    expect(health.buildRevision).toBe(process.env.VEYDRIS_TEST_EXPECTED_REVISION);
  }
});

test("production CSP upgrades public hosts while local HTTP can load its assets", async ({ request }) => {
  const loopback = await request.get("/");
  const publicHost = await request.get("/", { headers: { Host: "veydris.example.test" } });
  await expect(loopback).toBeOK();
  await expect(publicHost).toBeOK();
  const localPolicy = loopback.headers()["content-security-policy"];
  const publicPolicy = publicHost.headers()["content-security-policy"];
  expect(localPolicy).toContain("default-src 'self'");
  expect(publicPolicy).toBe(`${localPolicy}; upgrade-insecure-requests`);
});
