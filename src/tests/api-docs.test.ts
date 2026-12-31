import { describe, it, expect } from "vitest";
import { BRAND } from "@/config/brand";
import { GET } from "@/app/api/docs/route";

describe("OpenAPI specification", () => {
  it("serves the OpenAPI 3.1 specification with registered paths and schemas", async () => {
    const res = await GET();
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toContain("application/json");

    const spec = await res.json();
    expect(spec.openapi).toBe("3.1.0");
    expect(spec.info.title).toContain(BRAND.name);
    expect(spec.info.version).toBe("1.0.0");
    expect(spec.paths).toBeDefined();

    // Verify key security & ASM endpoints are documented
    expect(spec.paths["/api/health"].head.responses["200"]).toBeDefined();
    const variants = spec.paths["/api/targets"].get.responses["200"].content["application/json"].schema.oneOf;
    expect(variants.map((variant: {type: string}) => variant.type)).toEqual(["array", "object"]);
    expect(spec.paths["/api/targets/consent"].post.requestBody.content["application/json"].schema.properties.expectedVersion.type)
      .toEqual(["string", "null"]);
    expect(spec.paths["/api/targets"]).toBeDefined();
    expect(spec.paths["/api/targets/control"].post.security).toEqual([{ cookieAuth: [] }]);
    expect(spec.paths["/api/scans"]).toBeDefined();
    for (const path of ["/api/code-analysis", "/api/code-analysis/batch"]) {
      const responses = spec.paths[path].post.responses;
      const preview = responses["200"].content["application/json"].schema;
      expect(preview.properties.previewOnly.const).toBe(true);
      expect(preview.additionalProperties).toBe(false);
      expect(Object.keys(preview.properties).sort()).toEqual(["previewOnly", "report", "scope"]);
      expect(responses["201"].content["application/json"].schema.required).toEqual(
        expect.arrayContaining(["id", "savedAt", "report", "scope", "evidence"])
      );
    }
    expect(spec.paths["/api/stress-test"]).toBeDefined();
    expect(spec.paths["/api/reports"]).toBeDefined();
    expect(spec.paths["/api/events"]).toBeDefined();
    expect(spec.paths["/api/github/pr-check"]).toBeDefined();
    expect(spec.paths["/api/remediation/hotfix"]).toBeDefined();
    expect(spec.paths["/api/remediation/github-pr"]).toBeDefined();

    // Verify component schemas
    expect(spec.components.schemas.HealthStatus).toBeDefined();
    expect(spec.components.schemas.Target).toBeDefined();
  });
});
