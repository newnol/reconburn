import { Resolver } from "node:dns/promises";
import type { MxRecord } from "node:dns";
import type { DnsRecords, Subdomain } from "./types";

/** Common subdomain wordlist for a light sweep. */
const SUB_WORDS = [
  "www", "mail", "remote", "blog", "webmail", "server", "ns1", "ns2", "smtp",
  "secure", "vpn", "m", "shop", "ftp", "mail2", "test", "portal", "ns", "ww1",
  "host", "support", "dev", "web", "bbs", "mx", "email", "cloud", "1", "mail1",
  "2", "forum", "owa", "www2", "gw", "admin", "store", "mx1", "cdn", "api",
  "exch", "exchange", "app", "gov", "2tty", "o53", "wsk", "beta", "staging",
  "stage", "prod", "internal", "intranet", "git", "svn", "jenkins", "ci",
  "jira", "confluence", "wiki", "docs", "status", "monitor", "grafana",
  "kibana", "elastic", "db", "sql", "mysql", "postgres", "redis", "mongo",
  "sso", "auth", "login", "id", "account", "dashboard", "panel", "cpanel",
  "whm", "plesk", "backup", "old", "new", "demo", "sandbox", "uat", "preprod",
  "assets", "static", "img", "images", "media", "video", "download", "files",
  "share", "cloudftp", "nas", "print", "corp", "vpn2", "ssl", "proxy",
  "gateway", "edge", "lb", "redirect", "go", "link", "short", "help", "kb",
  "support2", "chat", "mobile", "android", "ios", "aws", "azure", "k8s",
];

const RESOLVE_TIMEOUT_MS = 4000;
const HTTP_PROBE_TIMEOUT_MS = 4000;
const HTTP_PROBE_HOSTS = 12;
const UA = "Reconburn/0.3 (authorized recon)";

function withTimeout<T>(p: Promise<T>, ms: number, fallback: T): Promise<T> {
  return Promise.race([
    p.catch(() => fallback),
    new Promise<T>((resolve) => setTimeout(() => resolve(fallback), ms)),
  ]);
}

export async function resolveDomain(domain: string): Promise<{ records: DnsRecords; ip: string }> {
  const resolver = new Resolver();
  const [a, aaaa, mx, ns, txt] = await Promise.all([
    withTimeout(resolver.resolve4(domain), RESOLVE_TIMEOUT_MS, [] as string[]),
    withTimeout(resolver.resolve6(domain), RESOLVE_TIMEOUT_MS, [] as string[]),
    withTimeout(resolver.resolveMx(domain), RESOLVE_TIMEOUT_MS, [] as MxRecord[]),
    withTimeout(resolver.resolveNs(domain), RESOLVE_TIMEOUT_MS, [] as string[]),
    withTimeout(resolver.resolveTxt(domain), RESOLVE_TIMEOUT_MS, [] as string[][]),
  ]);
  return {
    records: {
      a,
      aaaa,
      mx: mx.map((m) => `${m.priority} ${m.exchange}`),
      ns,
      txt: txt.map((chunks) => chunks.join("")),
    },
    ip: a[0] ?? aaaa[0] ?? "",
  };
}

/** Detect wildcard DNS: a random label resolving means every label "exists". */
export async function detectWildcard(domain: string): Promise<boolean> {
  const resolver = new Resolver();
  const probe = `rb-${Date.now().toString(36)}-wildcard.${domain}`;
  const a = await withTimeout(resolver.resolve4(probe), RESOLVE_TIMEOUT_MS, [] as string[]);
  return a.length > 0;
}

async function probeSubdomain(resolver: Resolver, host: string): Promise<Subdomain | null> {
  const [a, cname] = await Promise.all([
    withTimeout(resolver.resolve4(host), RESOLVE_TIMEOUT_MS, [] as string[]),
    withTimeout(resolver.resolveCname(host), RESOLVE_TIMEOUT_MS, [] as string[]),
  ]);
  if (a.length === 0 && cname.length === 0) return null;
  return {
    host,
    ip: a[0] ?? "",
    cname: cname[0] ?? "",
    status: 0,
    title: "",
  };
}

/** Light HTTP check for a live subdomain: https first, then http. */
async function probeSubHttp(sub: Subdomain): Promise<Subdomain> {
  for (const url of [`https://${sub.host}`, `http://${sub.host}`]) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), HTTP_PROBE_TIMEOUT_MS);
      const res = await fetch(url, {
        redirect: "manual",
        signal: controller.signal,
        headers: { "user-agent": UA },
      });
      clearTimeout(timer);
      const body = res.status >= 200 && res.status < 400 ? await res.text().catch(() => "") : "";
      const titleMatch = body.match(/<title[^>]*>([^<]{0, 120})<\/title>/i);
      return {
        ...sub,
        status: res.status,
        title: (titleMatch?.[1] ?? "").replace(/\s+/g, " ").trim(),
      };
    } catch {
      // try the next scheme
    }
  }
  return sub;
}

/** Brute-force a wordlist against the domain, then HTTP-probe the first hits. */
export async function sweepSubdomains(domain: string, concurrency = 32): Promise<Subdomain[]> {
  const resolver = new Resolver();
  const found: Subdomain[] = [];
  const queue = SUB_WORDS.map((w) => `${w}.${domain}`);

  let cursor = 0;
  async function worker() {
    while (cursor < queue.length) {
      const host = queue[cursor++];
      const hit = await probeSubdomain(resolver, host);
      if (hit) found.push(hit);
    }
  }

  await Promise.all(Array.from({ length: concurrency }, worker));

  // Enrich the first hits with an HTTP status and page title.
  const toProbe = found.slice(0, HTTP_PROBE_HOSTS);
  const rest = found.slice(HTTP_PROBE_HOSTS);
  let httpCursor = 0;
  async function httpWorker() {
    while (httpCursor < toProbe.length) {
      const idx = httpCursor++;
      toProbe[idx] = await probeSubHttp(toProbe[idx]);
    }
  }
  await Promise.all(Array.from({ length: 6 }, httpWorker));

  return [...toProbe, ...rest].sort((x, y) => x.host.localeCompare(y.host));
}
