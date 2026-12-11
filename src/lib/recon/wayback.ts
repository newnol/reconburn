import type { WaybackInfo } from "./types";

const UA = "Reconburn/0.3 (authorized recon)";
const CDX = "https://web.archive.org/cdx/search/cdx";
const TIMEOUT_MS = 9000;

/** Patterns that make an archived URL worth an operator's attention. */
const INTERESTING =
  /(admin|login|signin|signup|dashboard|config|backup|dump|\.sql|\.env|\.bak|upload|api|token|secret|key|test|debug|phpinfo|wp-admin|cpanel|webmail|\.git)/i;

/** Pull historical URLs for the domain from the Wayback Machine CDX API. */
export async function fetchWayback(domain: string): Promise<WaybackInfo | null> {
  const url =
    `${CDX}?url=*.${domain}/*&output=json&collapse=urlkey&fl=original,timestamp,statuscode` +
    `&filter=statuscode:200&limit=500`;
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    const res = await fetch(url, { signal: controller.signal, headers: { "user-agent": UA } });
    clearTimeout(timer);
    if (!res.ok) return null;
    const rows = (await res.json()) as unknown;
    if (!Array.isArray(rows) || rows.length < 2) return null;

    const seen = new Set<string>();
    const interesting: string[] = [];
    const endpoints: { url: string; archived: string }[] = [];

    for (const row of rows.slice(1)) {
      if (!Array.isArray(row) || typeof row[0] !== "string") continue;
      const original = row[0];
      if (seen.has(original)) continue;
      seen.add(original);
      if (INTERESTING.test(original) && interesting.length < 20) {
        interesting.push(original.slice(0, 160));
      }
      if (endpoints.length < 60) {
        const ts = typeof row[1] === "string" ? row[1].slice(0, 4) + "-" + row[1].slice(4, 6) + "-" + row[1].slice(6, 8) : "";
        endpoints.push({ url: original.slice(0, 200), archived: ts });
      }
    }

    return { total: seen.size, endpoints, interesting };
  } catch {
    return null;
  }
}
