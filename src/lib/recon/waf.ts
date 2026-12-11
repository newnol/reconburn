import type { WafInfo } from "./types";

interface Sig {
  name: string;
  tests: { header: string; needle?: string }[];
}

/** Header signatures for edge/WAF products. Passive: read from the main probe. */
const SIGS: Sig[] = [
  { name: "Cloudflare", tests: [{ header: "server", needle: "cloudflare" }, { header: "cf-ray" }, { header: "cf-cache-status" }] },
  { name: "AWS WAF", tests: [{ header: "x-amzn-waf-action" }] },
  { name: "CloudFront", tests: [{ header: "via", needle: "cloudfront" }, { header: "x-amz-cf-id" }] },
  { name: "Akamai", tests: [{ header: "server", needle: "akamai" }, { header: "x-akamai-transformed" }] },
  { name: "Fastly", tests: [{ header: "x-served-by", needle: "cache-" }, { header: "x-fastly-request-id" }] },
  { name: "Sucuri", tests: [{ header: "server", needle: "sucuri" }, { header: "x-sucuri-id" }] },
  { name: "Imperva", tests: [{ header: "x-iinfo" }, { header: "server", needle: "imperva" }] },
  { name: "Azure Front Door", tests: [{ header: "x-azure-ref" }, { header: "server", needle: "microsoft-azure" }] },
  { name: "Vercel Edge", tests: [{ header: "server", needle: "vercel" }, { header: "x-vercel-id" }] },
  { name: "F5 BIG-IP", tests: [{ header: "server", needle: "bigip" }, { header: "x-f5" }] },
  { name: "nginx", tests: [{ header: "server", needle: "nginx" }] },
  { name: "Apache", tests: [{ header: "server", needle: "apache" }] },
  { name: "Microsoft IIS", tests: [{ header: "server", needle: "microsoft-iis" }] },
  { name: "Caddy", tests: [{ header: "server", needle: "caddy" }] },
];

/** Detect edge/WAF products from measured response headers. */
export function detectWaf(headers: Record<string, string>): WafInfo[] {
  const lower: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = (v ?? "").toLowerCase();
  const out: WafInfo[] = [];
  for (const sig of SIGS) {
    for (const t of sig.tests) {
      const val = lower[t.header.toLowerCase()] ?? "";
      if (val && (!t.needle || val.includes(t.needle))) {
        out.push({ name: sig.name, evidence: `${t.header}: ${val.slice(0, 80)}` });
        break;
      }
    }
  }
  return out;
}
