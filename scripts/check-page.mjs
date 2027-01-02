import { request } from "node:http";
import { parse } from "parse5";
import { BUILD_REVISION_HEADER, normalizeBuildRevision } from "../src/config/build-revision.mjs";

const maxBytes = 64 * 1024;
const timeoutMs = 5_000;
const revisionHeader = BUILD_REVISION_HEADER.toLowerCase();
const usage = "Usage: node scripts/check-page.mjs <port 1024–65535> </path>\n"
  + "Use a local path of up to 129 characters with letters, digits, slashes, hyphens or underscores.";
// Keep the CLI's accepted paths compatible with the local evidence importer.
const localRoutePath = /^\/(?:[a-z0-9_-]+\/)*[a-z0-9_-]*$/i;
const blockedStatuses = new Set([401, 403, 407, 429, 451]);
const redirectStatuses = new Set([300, 301, 302, 303, 305, 307, 308]);
const headingPattern = /^h[1-6]$/;
const loginLabel = /^(?:please )?(?:sign[ -]?in|log[ -]?in|access denied|unauthori[sz]ed|authentication required)\b/i;
const challengeLabel = /^(?:verify (?:that )?you(?: are|'re) human|just a moment|checking your browser)\b/i;
const errorLabel = /^(?:[45]\d{2}\b|error\b|page not found\b|not found\b|internal server error\b|service unavailable\b|bad gateway\b|gateway timeout\b|something went wrong\b|application error\b)/i;

function newReport(path) {
  return {
    format: "veydris-page-1",
    path,
    observedAt: new Date().toISOString(),
    revision: null,
    status: null,
    kind: "unavailable",
    bytes: null,
    checks: {
      title: null,
      language: null,
      viewport: null,
      headingCount: null,
      canonical: null,
      robotsNoindex: null,
      cacheControl: null,
      contentSecurityPolicy: null,
      contentSecurityPolicyReportOnly: null,
      frameOptions: null,
    },
  };
}

function responseKind(status, headers) {
  if (redirectStatuses.has(status)) return "redirect";
  if (blockedStatuses.has(status) || headers["www-authenticate"] || headers["cf-mitigated"]) return "blocked";
  if (status >= 400) return "error";
  if (status === 206) return "partial";
  const [mime, ...parameters] = (headers["content-type"] ?? "").toLowerCase().split(";");
  const charset = parameters.find(parameter => /^\s*charset\s*=/.test(parameter))?.split("=")[1].trim();
  if (status !== 200 || mime.trim() !== "text/html"
      || (charset && !/^(?:utf-?8|us-ascii|"utf-?8"|"us-ascii")$/.test(charset))
      || (headers["content-encoding"] && headers["content-encoding"].toLowerCase() !== "identity")
      || /^\s*attachment\b/i.test(headers["content-disposition"] ?? "")) return "unsupported";
  return "html";
}

function* elements(root) {
  const pending = [root];
  while (pending.length) {
    const node = pending.pop();
    if (node.namespaceURI === "http://www.w3.org/1999/xhtml") yield node;
    for (let i = (node.childNodes?.length ?? 0) - 1; i >= 0; i--) pending.push(node.childNodes[i]);
  }
}

function attr(node, name) {
  return node.attrs?.find(attribute => attribute.name === name && !attribute.namespace)?.value ?? "";
}

function elementText(root) {
  const pending = [root];
  const text = [];
  while (pending.length) {
    const node = pending.pop();
    if (node.nodeName === "#text") text.push(node.value);
    if (["script", "style"].includes(node.tagName)) continue;
    for (let i = (node.childNodes?.length ?? 0) - 1; i >= 0; i--) pending.push(node.childNodes[i]);
  }
  return text.join("").trim();
}

function checkHtml(report, source, headers) {
  const nodes = [...elements(parse(source))];
  const html = nodes.find(node => node.tagName === "html");
  const head = nodes.find(node => node.tagName === "head");
  const metadata = [...elements(head)];
  const title = metadata.find(node => node.tagName === "title");
  const headings = nodes.filter(node => headingPattern.test(node.tagName));
  const labels = [title, ...headings.filter(node => node.tagName === "h1")].filter(Boolean).map(elementText);
  if (labels.every(label => !label)) labels.push(elementText(nodes.find(node => node.tagName === "body")));
  const labelParts = labels.flatMap(label => label.split(/ [|–—-] /).map(part => part.trim()));
  const authInput = nodes.some(node => node.tagName === "input" && attr(node, "type").trim().toLowerCase() === "password");
  const metas = metadata.filter(node => node.tagName === "meta");
  const refresh = metas.some(node => attr(node, "http-equiv").trim().toLowerCase() === "refresh");

  if (authInput || refresh || labelParts.some(label => loginLabel.test(label) || challengeLabel.test(label))) {
    report.kind = "blocked";
    return;
  }
  if (labelParts.some(label => errorLabel.test(label))
      || nodes.some(node => attr(node, "id") === "__next_error__")) {
    report.kind = "error";
    return;
  }

  const robots = metas.filter(node => attr(node, "name").trim().toLowerCase() === "robots");
  report.checks = {
    title: Boolean(title && elementText(title)),
    language: Boolean(attr(html, "lang").trim()),
    viewport: metas.some(node => attr(node, "name").trim().toLowerCase() === "viewport"
      && Boolean(attr(node, "content").trim())),
    headingCount: headings.length,
    canonical: metadata.some(node => node.tagName === "link"
      && attr(node, "rel").toLowerCase().split(/\s+/).includes("canonical")
      && Boolean(attr(node, "href").trim())),
    robotsNoindex: robots.some(node => /(?:^|[,\s])(?:noindex|none)(?:$|[,\s])/i.test(attr(node, "content"))),
    cacheControl: Boolean(headers["cache-control"]?.trim()),
    contentSecurityPolicy: Boolean(headers["content-security-policy"]?.trim()),
    contentSecurityPolicyReportOnly: Boolean(headers["content-security-policy-report-only"]?.trim()),
    frameOptions: Boolean(headers["x-frame-options"]?.trim()),
  };
}

function readPage(port, path) {
  const report = newReport(path);
  return new Promise(resolve => {
    const req = request({
      hostname: "127.0.0.1", family: 4, agent: false, port, path, method: "GET",
      headers: { "Accept-Encoding": "identity" },
    }, res => {
      report.status = res.statusCode;
      report.revision = normalizeBuildRevision(res.headers[revisionHeader]);
      report.kind = responseKind(res.statusCode, res.headers);
      res.on("error", interrupted);
      if (report.kind !== "html") {
        finish();
        return;
      }
      if (Number(res.headers["content-length"]) > maxBytes) {
        report.kind = "partial";
        finish();
        return;
      }

      const chunks = [];
      report.bytes = 0;
      res.on("data", chunk => {
        if (report.bytes + chunk.length > maxBytes) {
          report.bytes = maxBytes;
          report.kind = "partial";
          finish();
          return;
        }
        report.bytes += chunk.length;
        chunks.push(chunk);
      });
      res.on("end", () => {
        if (finished) return;
        if (report.bytes === 0) {
          report.kind = "unsupported";
        } else {
          try {
            const source = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks, report.bytes));
            checkHtml(report, source, res.headers);
          } catch {
            report.kind = "error";
          }
        }
        finish();
      });
    });

    let finished = false;
    function finish() {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      req.destroy();
      resolve(report);
    }
    function interrupted() {
      if (finished) return;
      report.kind = report.status === null ? "unavailable" : "partial";
      finish();
    }
    const timer = setTimeout(interrupted, timeoutMs);
    req.on("error", interrupted);
    req.end();
  });
}

const [port, path, ...extra] = process.argv.slice(2);
if (extra.length || !/^\d{4,5}$/.test(port) || Number(port) < 1024 || Number(port) > 65535
    || !path || path.length > 129 || !localRoutePath.test(path) || /\s/.test(path)) {
  console.error(usage);
  process.exitCode = 2;
} else {
  const report = await readPage(Number(port), path);
  console.log(JSON.stringify(report));
  process.exitCode = report.kind === "html" ? 0 : 1;
}
