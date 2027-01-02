import { describe, it, expect } from "vitest";
import { z } from "zod";
import { BRAND } from "@/config/brand";
import { GET } from "@/app/api/docs/route";
import { pageEvidenceSchema } from "@/lib/website-check/pageEvidence";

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

  it("documents the compatible page-check payload, authentication and retry contract", async () => {
    const spec = await (await GET()).json();
    const path = spec.paths["/api/page-checks"];
    expect(path.get.security).toEqual([{ cookieAuth: [] }, { bearerAuth: [] }]);
    expect(path.post.security).toEqual([{ cookieAuth: [] }]);
    expect(path.post.parameters.map((parameter: { name: string; required: boolean }) =>
      [parameter.name, parameter.required])).toEqual([["Origin", true], ["Idempotency-Key", true]]);

    const body = path.post.requestBody.content["application/json"].schema;
    expect(body.required).toEqual(["url", "evidence"]);
    expect(body.properties.evidence.$ref).toBe("#/components/schemas/PageEvidenceImport");
    expect(spec.components.schemas.PageEvidence).toMatchObject(z.toJSONSchema(pageEvidenceSchema, { io: "input" }));
    expect(spec.components.schemas.PageEvidenceImport.allOf[0]).toEqual({ $ref: "#/components/schemas/PageEvidence" });

    const history = path.get.responses["200"].content["application/json"].schema;
    expect(history.required).toEqual(["recent", "selected", "earlier"]);
    expect(history.properties.recent.maxItems).toBe(25);
    for (const key of ["selected", "earlier"]) {
      expect(history.properties[key].anyOf).toContainEqual({ type: "null" });
      expect(history.properties[key].anyOf[0].properties.evidence.$ref).toBe("#/components/schemas/PageEvidence");
    }
    expect(path.post.responses["200"].content).toEqual(path.post.responses["201"].content);
    expect(path.post.responses["201"].content["application/json"].schema.required).toEqual(["id"]);
    expect(path.post.responses["429"].headers["Retry-After"].schema.type).toBe("integer");
    expect(Object.keys(path.post.responses)).toEqual(["200", "201", "400", "401", "403", "408", "409", "413", "429", "500"]);
  });
});
