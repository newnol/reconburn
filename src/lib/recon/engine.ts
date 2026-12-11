import { detectWildcard, resolveDomain, sweepSubdomains } from "./dns";
import { probeHttp } from "./http";
import { scanPorts } from "./ports";
import { probeTls } from "./tls";
import { probePaths } from "./paths";
import { detectWaf } from "./waf";
import { probeCors } from "./cors";
import { analyzeMail } from "./mail";
import { fetchWayback } from "./wayback";
import { deriveFindings } from "./findings";
import type { ReconResult } from "./types";

export const DOMAIN_RE = /(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}/i;

export function extractDomain(message: string): string | null {
  const m = message.match(DOMAIN_RE);
  return m ? m[0].replace(/\.$/, "").toLowerCase() : null;
}

export function isValidDomain(domain: string): boolean {
  return DOMAIN_RE.test(domain) && domain.length <= 253;
}

/** Reserved / private / link-local space. Refused by default so a public
 *  deployment cannot be turned into an SSRF pivot against internal networks
 *  or cloud metadata. Override with RECONBURN_ALLOW_PRIVATE=1. */
export function isReservedIp(ip: string): boolean {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  const v6 = ip.toLowerCase();
  if (v6 === "::" || v6 === "::1") return true;
  if (v6.startsWith("fe") || v6.startsWith("fc") || v6.startsWith("fd")) return true;
  if (v6.startsWith("::ffff:")) return isReservedIp(v6.slice(7));
  return false;
}

/**
 * One authorized recon pass. Pure Node: DNS lookups, a light subdomain sweep,
 * an HTTP header probe, a TLS cert grab, a TCP connect scan of the top ports
 * with per-service verification, a signature-verified sensitive-path probe,
 * edge/WAF detection, a CORS policy probe, SPF/DMARC mail analysis, and
 * Wayback Machine historical endpoints. No external binaries.
 */
export async function runRecon(domain: string): Promise<ReconResult> {
  const errors: string[] = [];
  const scannedAt = new Date().toISOString();

  const guard = async <T>(label: string, p: () => Promise<T>, fallback: T): Promise<T> => {
    try {
      return await p();
    } catch (e) {
      errors.push(`${label}: ${e instanceof Error ? e.message : String(e)}`);
      return fallback;
    }
  };

  const { records, ip } = await guard("dns", () => resolveDomain(domain), { records: { a: [], aaaa: [], mx: [], ns: [], txt: [] }, ip: "" });

  if (!ip) {
    return {
      domain,
      ip: "",
      scannedAt,
      dns: records,
      wildcard: false,
      subdomains: [],
      http: null,
      ports: [],
      tls: null,
      paths: [],
      waf: [],
      cors: null,
      mail: null,
      wayback: null,
      findings: [
        {
          severity: "info",
          title: "Domain does not resolve",
          evidence: `No A/AAAA record found for ${domain}. Nothing to scan.`,
          fix: "Check the spelling, or the target may be internal-only.",
        },
      ],
      errors,
    };
  }

  if (isReservedIp(ip) && process.env.RECONBURN_ALLOW_PRIVATE !== "1") {
    return {
      domain,
      ip,
      scannedAt,
      dns: records,
      wildcard: false,
      subdomains: [],
      http: null,
      ports: [],
      tls: null,
      paths: [],
      waf: [],
      cors: null,
      mail: null,
      wayback: null,
      findings: [
        {
          severity: "info",
          title: "Target resolves to private or reserved space",
          evidence: `${domain} resolves to ${ip}, which is private, loopback, or link-local. Reconburn refuses to scan internal space by default so a public deployment cannot be abused as an SSRF pivot.`,
          fix: "Set RECONBURN_ALLOW_PRIVATE=1 if this target is genuinely inside your authorized lab.",
        },
      ],
      errors,
    };
  }

  const [wildcard, subdomains, http, ports, tls, mail, wayback] = await Promise.all([
    guard("wildcard", () => detectWildcard(domain), false),
    guard("subs", () => sweepSubdomains(domain), [] as ReconResult["subdomains"]),
    guard("http", () => probeHttp(domain), null),
    guard("ports", () => scanPorts(ip, domain), [] as ReconResult["ports"]),
    guard("tls", () => probeTls(domain), null),
    guard("mail", () => analyzeMail(domain, records.txt), null),
    guard("wayback", () => fetchWayback(domain), null),
  ]);

  // Web-dependent probes run against the origin that actually answered.
  let pathResults: ReconResult["paths"] = [];
  let cors: ReconResult["cors"] = null;
  if (http) {
    const origin = new URL(http.finalUrl).origin;
    [pathResults, cors] = await Promise.all([
      guard("paths", () => probePaths(origin), [] as ReconResult["paths"]),
      guard("cors", () => probeCors(origin), null),
    ]);
  }

  const partial = {
    domain,
    ip,
    scannedAt,
    dns: records,
    wildcard,
    subdomains: subdomains.slice(0, 40),
    http,
    ports,
    tls,
    paths: pathResults,
    waf: http ? detectWaf(http.headers) : [],
    cors,
    mail,
    wayback,
    errors,
  };

  return { ...partial, findings: deriveFindings(partial) };
}
