export const BUILD_REVISION_HEADER = "X-Veydris-Build-Revision";

export function normalizeBuildRevision(value) {
  return typeof value === "string" && /^[a-f0-9]{40}$/i.test(value) ? value.toLowerCase() : null;
}

export function resolveBuildRevision(env) {
  return normalizeBuildRevision(env.VEYDRIS_BUILD_REVISION)
    ?? normalizeBuildRevision(env.RENDER_GIT_COMMIT);
}
