// @ts-check
/**
 * Shared policy for the Next.js CSP and application SDK configuration.
 * No deployment-specific endpoints or ingest credentials are implicit.
 * @param {Record<string, string | undefined>} env
 */
export function resolveTelemetryConfig(env) {
  const scriptUrl = env.NEXT_PUBLIC_SENTINEL_URL?.trim() ?? "";
  const projectId = env.NEXT_PUBLIC_SENTINEL_PROJECT_ID?.trim() ?? "";
  const publicKey = env.NEXT_PUBLIC_SENTINEL_KEY?.trim() ?? "";
  const serviceName = env.NEXT_PUBLIC_SENTINEL_SERVICE?.trim() || "veydris";
  const disabled = { enabled: false, scriptUrl: "", origin: "", projectId: "", publicKey: "", serviceName };
  if (env.NEXT_PUBLIC_SENTINEL_ENABLED !== "true" || !projectId || !publicKey || !scriptUrl) {
    return disabled;
  }
  try {
    const url = new URL(scriptUrl);
    if (url.protocol !== "https:" || url.username || url.password || url.hash) return disabled;
    return { enabled: true, scriptUrl: url.href, origin: url.origin, projectId, publicKey, serviceName };
  } catch {
    return disabled;
  }
}
