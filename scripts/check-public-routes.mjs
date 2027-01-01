import { request } from "node:http";
import { SaxesParser } from "saxes";

const namespace = "http://www.sitemaps.org/schemas/sitemap/0.9";
const maxBytes = 64 * 1024;
const maxPages = 20;
const timeoutMs = 3000;
const loopback = "127.0.0.1";
const reservedPath = /^\/(?:api|admin|auth|dashboard|login|logout|register|reset-password)(?:\/|$)/i;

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

function publicPaths(entries, port) {
  const origins = new Set([`http://${loopback}:${port}`, `http://localhost:${port}`]);
  const paths = new Set();
  let skipped = 0;
  for (const entry of entries) {
    const url = URL.parse(entry);
    if (url && origins.has(url.origin) && url.href === url.origin + url.pathname
        && /^\/(?:[a-zA-Z0-9_-]+\/)*[a-zA-Z0-9_-]*$/.test(url.pathname)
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
    if (status === 429) return { path, status, note: "Rate limited. Wait before rechecking." };
    if (status >= 300 && status < 400) {
      return { path, status, note: "Redirected. Check the sitemap entry against the final public URL." };
    }
    if (status !== 200) return { path, status, note: "Check why this public route returned a non-success status." };
    if (mime?.split(";")[0].trim().toLowerCase() !== "text/html") {
      return { path, status, note: "Check why this route did not return an HTML content type." };
    }
    return { path, status };
  } catch {
    return { path, status: "Unavailable", note: "Confirm the local app is listening, then retry." };
  }
}

function renderReport(rows, skipped, remaining) {
  const lines = [
    "## Local public route check", "",
    "Scope: HEAD responses from the local build against its URL sitemap.",
    "",
    `HTML responses: ${rows.filter(row => !row.note).length}/${rows.length}. Sitemap entries excluded: ${skipped}. Eligible routes unchecked: ${remaining}.`,
    "",
  ];
  const first = rows.find(row => row.note);
  if (first) lines.push(`**Start here** · \`${first.path}\` · ${first.note}`, "");
  if (remaining && !first) lines.push(`Only the first ${maxPages} eligible routes are checked per run.`, "");
  if (rows.length) lines.push("| Route | HTTP | Finding |", "| --- | --- | --- |",
    ...rows.map(row => `| \`${row.path}\` | ${row.status} | ${row.note ?? "HTML response"} |`), "");
  else lines.push("No eligible local pages. Verify the app publishes its loopback origin in the sitemap.", "");
  lines.push("Review route names before sharing. Browser behavior and traffic capacity were outside this check.");
  return lines.join("\n");
}

async function run(args) {
  const [input] = args;
  const port = Number(input);
  if (args.length !== 1 || !/^\d{4,5}$/.test(input) || port < 1024 || port > 65535) {
    throw new Error("Use node scripts/check-public-routes.mjs 3000 with your app’s local port (1024–65535).");
  }
  const { text } = await localRequest(port, "/sitemap.xml", "GET");
  if (text === undefined) throw new Error("Could not open /sitemap.xml on this local port. Check that the sitemap returns HTTP 200.");
  const { paths, skipped } = publicPaths(sitemapEntries(text), port);
  const rows = [];
  for (const path of paths.slice(0, maxPages)) {
    const row = await checkPage(port, path);
    rows.push(row);
    if (row.status === 429) break;
  }
  const remaining = paths.length - rows.length;
  console.log(renderReport(rows, skipped, remaining));
  return !rows.length || rows.some(row => row.note) || remaining ? 1 : 0;
}

try {
  process.exitCode = await run(process.argv.slice(2));
} catch (error) {
  console.error(error.message);
  process.exitCode = 2;
}
