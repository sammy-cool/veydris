export const SAMPLE_MANIFESTS: Record<"npm" | "pypi" | "go", string> = {
  npm: JSON.stringify(
    {
      name: "sample-vulnerable-service",
      version: "1.2.0",
      dependencies: {
        lodash: "4.17.19",
        minimist: "1.2.5",
        axios: "1.4.0",
        next: "15.1.0",
      },
    },
    null,
    2
  ),
  pypi: `urllib3==1.26.15\ncryptography==39.0.0\nPyYAML==5.3.1\nrequests==2.28.2\n`,
  go: `module github.com/acme/edge-gateway\n\ngo 1.21\n\nrequire (\n\tgolang.org/x/net v0.15.0\n\tgolang.org/x/crypto v0.14.0\n\tgithub.com/gin-gonic/gin v1.9.0\n)\n`,
};

function canonical(value: object) {
  // Only the sample's top-level fields and dependency map can match.
  const entries = Object.entries(value);
  if (entries.length !== 3) return null;
  const deps = Object.getOwnPropertyDescriptor(value, "dependencies")?.value;
  if (!deps || typeof deps !== "object" || Array.isArray(deps)) return null;
  const sorted = (obj: object) => Object.keys(obj).sort();
  if (sorted(value).join() !== "dependencies,name,version" ||
      Object.values(deps).some(item => typeof item !== "string") ||
      entries.some(([key, item]) => key !== "dependencies" && typeof item !== "string")) return null;
  return JSON.stringify(value, [...sorted(value), ...sorted(deps)]);
}

const npmSample = canonical(JSON.parse(SAMPLE_MANIFESTS.npm));

export function isPracticeManifest(input: { manifestJson?: object; rawManifestText?: string }) {
  if (input.manifestJson && canonical(input.manifestJson) === npmSample) return true;
  const raw = input.rawManifestText?.trim().replaceAll("\r\n", "\n");
  return Object.values(SAMPLE_MANIFESTS).some(sample => sample.trim() === raw);
}
