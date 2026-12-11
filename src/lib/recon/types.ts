export interface DnsRecords {
  a: string[];
  aaaa: string[];
  mx: string[];
  ns: string[];
  txt: string[];
}

export interface Subdomain {
  host: string;
  ip: string;
  cname: string;
  status: number;
  title: string;
}

export interface CookieInfo {
  name: string;
  secure: boolean;
  httpOnly: boolean;
}

export interface HttpProbe {
  finalUrl: string;
  https: boolean;
  status: number;
  title: string;
  server: string;
  poweredBy: string;
  hsts: boolean;
  csp: boolean;
  cookies: CookieInfo[];
  techHints: string[];
  /** Raw response headers, lowercased keys, for edge/WAF detection. */
  headers: Record<string, string>;
}

export type PortState = "open" | "closed";

export interface PortResult {
  port: number;
  service: string;
  state: PortState;
  /** True only when the service actually answered (banner or protocol response). */
  verified: boolean;
  banner: string;
}

export interface TlsInfo {
  subject: string;
  issuer: string;
  validFrom: string;
  validTo: string;
  daysLeft: number;
  sanCount: number;
}

export type PathVerdict = "exposed" | "present" | "gone";

export interface PathResult {
  path: string;
  label: string;
  status: number;
  verdict: PathVerdict;
  severity: Severity;
  detail: string;
  fix: string;
}

export interface WafInfo {
  name: string;
  evidence: string;
}

export interface CorsInfo {
  tested: boolean;
  acao: string;
  acac: string;
  wildcard: boolean;
  reflected: boolean;
  vulnerable: boolean;
}

export interface MailInfo {
  spf: string;
  dmarc: string;
  dmarcPolicy: string;
  issues: Finding[];
}

export interface WaybackInfo {
  total: number;
  endpoints: { url: string; archived: string }[];
  interesting: string[];
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface Finding {
  severity: Severity;
  title: string;
  evidence: string;
  fix: string;
}

export interface ReconResult {
  domain: string;
  ip: string;
  scannedAt: string;
  dns: DnsRecords;
  wildcard: boolean;
  subdomains: Subdomain[];
  http: HttpProbe | null;
  ports: PortResult[];
  tls: TlsInfo | null;
  paths: PathResult[];
  waf: WafInfo[];
  cors: CorsInfo | null;
  mail: MailInfo | null;
  wayback: WaybackInfo | null;
  findings: Finding[];
  errors: string[];
}

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};
