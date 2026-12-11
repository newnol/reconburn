import type { CookieInfo, HttpProbe } from "./types";

const PROBE_TIMEOUT_MS = 8000;
const UA = "Reconburn/0.3 (authorized recon)";

interface RawProbe {
  url: string;
  status: number;
  headers: Headers;
  body: string;
}

async function fetchPage(url: string, signal: AbortSignal): Promise<RawProbe | null> {
  try {
    const res = await fetch(url, {
      redirect: "follow",
      signal,
      headers: { "user-agent": UA, accept: "text/html,application/xhtml+xml" },
    });
    const body = await res.text().catch(() => "");
    return { url: res.url || url, status: res.status, headers: res.headers, body: body.slice(0, 8192) };
  } catch {
    return null;
  }
}

function parseCookies(headers: Headers): CookieInfo[] {
  const out: CookieInfo[] = [];
  const getSetCookie = (headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
  const setCookies: string[] =
    typeof getSetCookie === "function"
      ? getSetCookie.call(headers)
      : ([headers.get("set-cookie")].filter(Boolean) as string[]);
  for (const raw of setCookies) {
    const name = raw.split("=")[0]?.trim() ?? "";
    if (!name) continue;
    const lower = raw.toLowerCase();
    out.push({ name, secure: lower.includes("secure"), httpOnly: lower.includes("httponly") });
  }
  return out;
}

function sniffTech(headers: Headers, body: string): string[] {
  const hints = new Set<string>();
  const h = (k: string) => (headers.get(k) ?? "").toLowerCase();
  const server = h("server");
  const powered = h("x-powered-by");
  const generator = h("x-generator");

  for (const [needle, label] of [
    ["nginx", "nginx"],
    ["apache", "apache"],
    ["cloudflare", "cloudflare"],
    ["microsoft-iis", "IIS"],
    ["caddy", "caddy"],
    ["traefik", "traefik"],
  ] as const) {
    if (server.includes(needle)) hints.add(label);
  }
  if (powered) hints.add(powered);
  if (generator) hints.add(generator);

  const lower = body.toLowerCase();
  for (const [needle, label] of [
    ["wp-content", "wordpress"],
    ["_next/static", "next.js"],
    ["__nuxt", "nuxt"],
    ["data-reactroot", "react"],
    ["ng-app", "angular"],
    ["jquery", "jquery"],
    ["laravel_session", "laravel"],
    ["django", "django"],
    ["cloudflare", "cloudflare"],
  ] as const) {
    if (lower.includes(needle)) hints.add(label);
  }
  return [...hints].slice(0, 12);
}

/** Probe https first, fall back to http. */
export async function probeHttp(domain: string): Promise<HttpProbe | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS * 2);
  try {
    let raw = await fetchPage(`https://${domain}`, controller.signal);
    let https = true;
    if (!raw) {
      raw = await fetchPage(`http://${domain}`, controller.signal);
      https = false;
    }
    if (!raw) return null;

    const titleMatch = raw.body.match(/<title[^>]*>([^<]{0, 160})<\/title>/i);
    const title = (titleMatch?.[1] ?? "").replace(/\s+/g, " ").trim();

    const headers: Record<string, string> = {};
    raw.headers.forEach((value, key) => {
      headers[key.toLowerCase()] = value;
    });

    return {
      finalUrl: raw.url,
      https,
      status: raw.status,
      title,
      server: raw.headers.get("server") ?? "",
      poweredBy: raw.headers.get("x-powered-by") ?? "",
      hsts: Boolean(raw.headers.get("strict-transport-security")),
      csp: Boolean(raw.headers.get("content-security-policy")),
      cookies: parseCookies(raw.headers),
      techHints: sniffTech(raw.headers, raw.body),
      headers,
    };
  } finally {
    clearTimeout(timer);
  }
}
