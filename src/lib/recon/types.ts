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
