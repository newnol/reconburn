import type { Finding, PortResult, ReconResult, Severity } from "./types";

const RISKY_PORTS: Record<number, { service: string; severity: Severity; why: string }> = {
  21: { service: "FTP", severity: "high", why: "FTP often allows anonymous access and sends credentials in cleartext." },
  23: { service: "Telnet", severity: "critical", why: "Telnet sends everything in cleartext, including logins." },
  25: { service: "SMTP", severity: "medium", why: "An internet-facing MTA invites open-relay abuse and user enumeration." },
  110: { service: "POP3", severity: "medium", why: "Cleartext mail protocol exposed to the internet." },
  135: { service: "MSRPC", severity: "high", why: "Windows RPC exposed to the internet is a classic pivot point." },
  139: { service: "NetBIOS", severity: "high", why: "NetBIOS exposure leaks host names and shares." },
  445: { service: "SMB", severity: "critical", why: "Internet-facing SMB is a common ransomware and worm entry path." },
  1433: { service: "MSSQL", severity: "critical", why: "A database port facing the internet should never happen." },
  1521: { service: "Oracle DB", severity: "critical", why: "A database port facing the internet should never happen." },
  2049: { service: "NFS", severity: "high", why: "NFS exports are frequently misconfigured for anonymous access." },
  3306: { service: "MySQL", severity: "critical", why: "A database port facing the internet should never happen." },
  3389: { service: "RDP", severity: "high", why: "Internet-facing RDP is a primary brute-force and BlueKeep-style target." },
  5432: { service: "PostgreSQL", severity: "critical", why: "A database port facing the internet should never happen." },
  5900: { service: "VNC", severity: "critical", why: "VNC often ships without authentication or encryption." },
  5985: { service: "WinRM", severity: "high", why: "Windows remote management exposed to the internet." },
  6379: { service: "Redis", severity: "critical", why: "Redis is often unauthenticated and allows file writes." },
  27017: { service: "MongoDB", severity: "critical", why: "Exposed MongoDB instances are mass-scraped within hours." },
};

/** Honest, header-level heuristics. No invented CVEs, no guessing.
 *  Port findings are only issued at full severity when the service actually
 *  answered (banner or protocol response). A bare TCP handshake is reported
 *  at low severity because transparent proxies and tarpits accept connections
 *  on behalf of the real target. Path findings require a content signature. */
export function deriveFindings(result: Omit<ReconResult, "findings">): Finding[] {
  const out: Finding[] = [];
  const { http, tls, ports, wildcard, subdomains, domain, paths, cors, mail, wayback, waf } = result;

  const openPorts = ports.filter((p) => p.state === "open");
  const unverified = openPorts.filter((p) => !p.verified);

  for (const p of openPorts) {
    const risky = RISKY_PORTS[p.port];
    if (!risky) continue;
    if (p.verified) {
      out.push({
        severity: risky.severity,
        title: `${risky.service} exposed on port ${p.port}`,
        evidence: `Service answered on ${domain}:${p.port}${p.banner ? `; banner: ${p.banner}` : ""}. ${risky.why}`,
        fix: `Move ${risky.service} behind a VPN or bastion, bind it to localhost, and firewall the port from the internet.`,
      });
    } else {
      out.push({
        severity: "low",
        title: `${risky.service} handshake on port ${p.port} (unverified)`,
        evidence: `TCP connect to ${domain}:${p.port} succeeded but the service never answered. A transparent proxy, firewall, or tarpit may be accepting on behalf of the target. ${risky.why}`,
        fix: "Confirm from a clean network before acting; if real, move the service behind a VPN or bastion and firewall it.",
      });
    }
  }

  if (unverified.length > 0) {
    out.push({
      severity: "info",
      title: `${unverified.length} open port(s) answered no protocol probe`,
      evidence: `Ports ${unverified.slice(0, 8).map((p) => p.port).join(", ")} completed the TCP handshake but returned no banner or response. This is the signature of a filtering proxy or a silent service, not proof of a live daemon.`,
      fix: "Re-run from an unfiltered network or with nmap -sV before treating these as real services.",
    });
  }

  // Sensitive paths: full severity only with a matched content signature.
  for (const p of paths) {
    if (p.verdict === "exposed") {
      out.push({
        severity: p.severity,
        title: `${p.label} exposed at ${p.path}`,
        evidence: `${p.path} returned ${p.status} and the content matched the expected signature (${p.detail}).`,
        fix: p.fix,
      });
    } else if (p.verdict === "present") {
      out.push({
        severity: "info",
        title: `${p.label} present at ${p.path} (unverified)`,
        evidence: `${p.path} answered with ${p.detail}. The content was not verified against a signature, so treat it as a lead, not a confirmed exposure.`,
        fix: p.fix,
      });
    }
  }

  if (cors && cors.vulnerable) {
    const withCreds = cors.acac.toLowerCase() === "true";
    out.push({
      severity: withCreds ? "high" : "medium",
      title: withCreds
        ? "CORS reflects any origin and allows credentials"
        : cors.wildcard
          ? "CORS policy is a wildcard (*)"
          : "CORS reflects any origin",
      evidence: `A request with a foreign Origin header got Access-Control-Allow-Origin: ${cors.acao || "(none)"}${withCreds ? " with Access-Control-Allow-Credentials: true" : ""}. ${withCreds ? "Any website can read authenticated responses cross-origin." : "Any website can read public responses cross-origin."}`,
      fix: "Whelist exact origins server-side, never reflect the request Origin, and only enable credentials for origins you control.",
    });
  }

  for (const issue of mail?.issues ?? []) {
    out.push(issue);
  }

  if (wayback && wayback.interesting.length > 0) {
    out.push({
      severity: "low",
      title: `${wayback.interesting.length} sensitive archived endpoint(s) in the Wayback Machine`,
      evidence: `Historical URLs still indexed for ${domain} include ${wayback.interesting.slice(0, 5).join(", ")}${wayback.interesting.length > 5 ? ", …" : ""}. Deleted does not mean gone: archived paths often still work or reveal old parameter names.`,
      fix: "Test whether these paths still resolve; enforce authentication on all of them and avoid guessable path names in the first place.",
    });
  }

  if (http) {
    if (!http.https) {
      out.push({
        severity: "high",
        title: "No HTTPS: the site only answers over plain HTTP",
        evidence: `https://${domain} did not answer; http://${domain} returned status ${http.status}.`,
        fix: "Provision a TLS certificate and redirect all HTTP traffic to HTTPS.",
      });
    } else if (!http.hsts) {
      out.push({
        severity: "medium",
        title: "Missing HSTS header",
        evidence: `No strict-transport-security header on ${http.finalUrl}. Browsers can be tricked into the first HTTP hop.`,
        fix: "Add `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`.",
      });
    }
    if (!http.csp) {
      out.push({
        severity: "medium",
        title: "Missing Content-Security-Policy header",
        evidence: `No CSP header on ${http.finalUrl}. Injected scripts face no browser-side restriction.`,
        fix: "Deploy a restrictive CSP (default-src 'self') and tighten it with report-only first.",
      });
    }
    if (http.server) {
      out.push({
        severity: "low",
        title: `Server header discloses software: ${http.server}`,
        evidence: "The response advertises its server software, aiding targeted exploit search.",
        fix: "Strip or genericize the Server header at the proxy.",
      });
    }
    if (http.poweredBy) {
      out.push({
        severity: "low",
        title: `X-Powered-By discloses stack: ${http.poweredBy}`,
        evidence: "The response leaks the application framework.",
        fix: "Disable the X-Powered-By header.",
      });
    }
    for (const cookie of http.cookies) {
      if (!cookie.secure || !cookie.httpOnly) {
        out.push({
          severity: "medium",
          title: `Cookie \u201C${cookie.name}\u201D lacks ${[!cookie.secure && "Secure", !cookie.httpOnly && "HttpOnly"].filter(Boolean).join(" + ")}`,
          evidence: `Set-Cookie for ${cookie.name} on ${http.finalUrl} misses protective flags.`,
          fix: `Set Secure and HttpOnly on ${cookie.name}; add SameSite where supported.`,
        });
      }
    }
  }

  if (tls) {
    if (tls.daysLeft < 0) {
      out.push({
        severity: "critical",
        title: "TLS certificate has expired",
        evidence: `Certificate for ${tls.subject} expired ${Math.abs(tls.daysLeft)} day(s) ago (issuer: ${tls.issuer}).`,
        fix: "Renew the certificate and automate rotation.",
      });
    } else if (tls.daysLeft < 14) {
      out.push({
        severity: "high",
        title: `TLS certificate expires in ${tls.daysLeft} day(s)`,
        evidence: `Certificate for ${tls.subject} (issuer: ${tls.issuer}) is about to lapse.`,
        fix: "Renew now and put expiry monitoring in place.",
      });
    }
  }

  if (wildcard) {
    out.push({
      severity: "low",
      title: "Wildcard DNS detected",
      evidence: `A random subdomain of ${domain} resolved, so any label "exists". Brute-force protection is pointless and typo domains resolve too.`,
      fix: "Prefer explicit records; keep wildcards only where CDN routing needs them.",
    });
  }

  if (subdomains.length >= 15) {
    out.push({
      severity: "info",
      title: `Large subdomain footprint: ${subdomains.length} live hosts from a 100-word list`,
      evidence: "Every live host is attack surface that needs its own patch and monitor cycle.",
      fix: "Inventory all subdomains, kill the stale ones, and monitor for new ones.",
    });
  }

  if (waf.length > 0) {
    out.push({
      severity: "info",
      title: `Edge protection detected: ${waf.map((w) => w.name).join(", ")}`,
      evidence: waf.map((w) => w.evidence).join("; ").slice(0, 300),
      fix: "Known edge present: expect WAF filtering on hostile payloads and tune further tests accordingly.",
    });
  }

  const order: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  return out.sort((a, b) => order[a.severity] - order[b.severity]);
}
