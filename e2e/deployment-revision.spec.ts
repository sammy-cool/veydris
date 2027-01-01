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
