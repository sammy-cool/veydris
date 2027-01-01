import { request } from "node:http";
import { SaxesParser } from "saxes";
import {
  LOCAL_ROUTE_LIMIT, localRouteMarkdown, localRoutePath,
} from "../src/lib/website-check/localRouteReport.ts";

// eslint-disable-next-line sonarjs/no-clear-text-protocols -- XML namespace identifier, never fetched.
const namespace = "http://www.sitemaps.org/schemas/sitemap/0.9";
const maxBytes = 64 * 1024;
const timeoutMs = 3000;
const loopback = "127.0.0.1";
const reservedPath = /^\/(?:api|admin|auth|dashboard|login|logout|register|reset-password)(?:\/|$)/i;
const usage = "Use node scripts/check-public-routes.mjs <port> [--json] [--canonical-origin <URL>].\n"
  + "Use your app’s local port (1024–65535). The canonical origin must be a normalized HTTPS root URL "
  + "(e.g. https://example.com) and only maps sitemap entries to local paths. Requests always go to 127.0.0.1.";

function localRequest(port, path, method) {
  return new Promise((resolve, reject) => {
    const req = request({ hostname: loopback, port, path, method, agent: false }, res => {
      const response = { status: res.statusCode, mime: res.headers["content-type"] };
      if (method === "HEAD" || res.statusCode !== 200) {
        res.destroy();
        resolve(response);
        return;
      }

      let bytes = 0;
      const chunks = [];
      res.on("data", chunk => {
        bytes += chunk.length;
        if (bytes > maxBytes) {
          reject(new Error("The sitemap exceeds 64 KiB."));
          res.destroy();
        } else {
          chunks.push(chunk);
        }
      });
      res.on("error", () => reject(new Error("The sitemap response was interrupted.")));
      res.on("end", () => resolve({ ...response, text: Buffer.concat(chunks, bytes).toString("utf8") }));
    });
    const timer = setTimeout(() => req.destroy(new Error("Local request timed out.")), timeoutMs);
    req.on("close", () => clearTimeout(timer));
    req.on("error", () => reject(new Error("The local server did not complete the request within 3 seconds.")));
    req.end();
  });
}

function sitemapEntries(xml) {
  const parser = new SaxesParser({ xmlns: true });
  const entries = [];
  const parents = [];
  let location;
  parser.on("doctype", () => { throw new Error("Document types are not supported in sitemaps."); });
  parser.on("error", () => { throw new Error("The sitemap is not valid XML."); });
  parser.on("opentag", tag => {
    const name = tag.uri === namespace ? tag.local : "";
    if (parents.length === 0 && name !== "urlset") {
      throw new Error("Use a local sitemap.xml containing a URL list.");
    }
    if (parents.join("/") === "urlset/url" && name === "loc") location = "";
    else if (location !== undefined) throw new Error("A sitemap location must contain a URL only.");
    parents.push(name);
  });
  const append = text => { if (location !== undefined) location += text; };
  parser.on("text", append);
  parser.on("cdata", append);
  parser.on("closetag", () => {
    if (location !== undefined) entries.push(location.trim());
    location = undefined;
    parents.pop();
  });
  parser.write(xml).close();
  return entries;
}

function publicPaths(entries, port, canonicalOrigin) {
  const origins = new Set([`http://${loopback}:${port}`, `http://localhost:${port}`]);
  if (canonicalOrigin) origins.add(canonicalOrigin);
  const paths = new Set();
  let skipped = 0;
  for (const entry of entries) {
    const url = URL.parse(entry);
    if (url && origins.has(url.origin) && url.href === url.origin + url.pathname
        && localRoutePath.test(url.pathname)
        && url.pathname.length <= 129 && !reservedPath.test(url.pathname)) {
      paths.add(url.pathname);
    } else {
      skipped++;
    }
  }
  return { paths: [...paths], skipped };
}

async function checkPage(port, path) {
  try {
    const { status, mime } = await localRequest(port, path, "HEAD");
    const html = status === 200 && mime?.split(";")[0].trim().toLowerCase() === "text/html";
    return { path, status, html };
  } catch {
    return { path, status: "Unavailable", html: false };
  }
}

function parseArgs([input, ...flags]) {
  const port = Number(input);
  if (!/^\d{4,5}$/.test(input) || port < 1024 || port > 65535) throw new Error(usage);

  let json = false;
  let canonicalOrigin;
  for (let i = 0; i < flags.length; i++) {
    if (flags[i] === "--json" && !json) {
      json = true;
    } else if (flags[i] === "--canonical-origin" && !canonicalOrigin) {
      const value = flags[++i];
      const url = URL.parse(value);
      if (url?.protocol !== "https:" || (value !== url.origin && value !== url.origin + "/")) {
        throw new Error(usage);
      }
      canonicalOrigin = url.origin;
    } else {
      throw new Error(usage);
    }
  }
  return { port, json, canonicalOrigin };
}

async function run(args) {
  const { port, json, canonicalOrigin } = parseArgs(args);
  const { text } = await localRequest(port, "/sitemap.xml", "GET");
  if (text === undefined) throw new Error("Could not open /sitemap.xml on this local port. Check that the sitemap returns HTTP 200.");
  const { paths, skipped } = publicPaths(sitemapEntries(text), port, canonicalOrigin);
  const measuredAt = new Date().toISOString();
  const rows = [];
  for (const path of paths.slice(0, LOCAL_ROUTE_LIMIT)) {
    const row = await checkPage(port, path);
    rows.push(row);
    if (row.status === 429) break;
  }
  const remaining = paths.length - rows.length;
  const report = { format: "veydris-local-routes-1", measuredAt, skipped, remaining, rows };
  console.log(json ? JSON.stringify(report, null, 2) : localRouteMarkdown(report));
  return !rows.length || rows.some(row => !row.html) || remaining ? 1 : 0;
}

try {
  process.exitCode = await run(process.argv.slice(2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}
