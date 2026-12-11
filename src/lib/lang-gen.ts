import type { ReconResult } from "./recon/types";

/** Escape a string for an OpenUI Lang double-quoted literal. */
function q(s: string): string {
  const clean = (s ?? "")
    .replace(/\\/g, "/")
    .replace(/"/g, "'")
    .replace(/[\r\n]+/g, " ")
    .trim();
  return `"${clean}"`;
}

function fmtDate(iso: string): string {
  const d = new Date(iso);
  return `${d.toISOString().slice(0, 16).replace("T", " ")} UTC`;
}

function reportMarkdown(r: ReconResult): string {
  const lines: string[] = [`# Reconburn report: ${r.domain}`, `Scanned: ${fmtDate(r.scannedAt)}`, `IP: ${r.ip || "n/a"}`, ""];
  lines.push("## Findings");
  for (const f of r.findings) lines.push(`- [${f.severity.toUpperCase()}] ${f.title}: ${f.evidence} Fix: ${f.fix}`);
  lines.push("", "## Open ports");
  for (const p of r.ports.filter((x) => x.state === "open"))
    lines.push(`- ${p.port}/${p.service}${p.verified ? "" : " (unverified handshake)"}${p.banner ? ` (${p.banner})` : ""}`);
  lines.push("", "## Sensitive paths");
  for (const p of r.paths.filter((x) => x.verdict !== "gone")) lines.push(`- ${p.path} [${p.verdict}] ${p.detail}`);
  if (r.cors?.tested) lines.push("", `## CORS: ACAO=${r.cors.acao || "none"} ACAC=${r.cors.acac || "none"}`);
  if (r.mail) lines.push("", `## Mail: SPF=${r.mail.spf || "none"} DMARC=${r.mail.dmarc || "none"}`);
  if (r.waf.length) lines.push("", `## Edge: ${r.waf.map((w) => w.name).join(", ")}`);
  if (r.wayback) {
    lines.push("", `## Wayback: ${r.wayback.total} archived URLs`);
    for (const u of r.wayback.interesting.slice(0, 10)) lines.push(`- ${u}`);
  }
  lines.push("", "## Subdomains");
  for (const s of r.subdomains) lines.push(`- ${s.host} ${s.ip}${s.status ? ` [${s.status}]` : ""}`);
  return lines.join("\n").slice(0, 6000);
}

/** Build the full OpenUI Lang program for a recon result. */
export function buildLangProgram(r: ReconResult): string {
  const openPorts = r.ports.filter((p) => p.state === "open");
  const confirmed = openPorts.filter((p) => p.verified);
  const riskyOpen = r.findings.some((f) => f.severity === "critical" || f.severity === "high");
  const maxSev = r.findings[0]?.severity ?? "info";
  const exposedPaths = r.paths.filter((p) => p.verdict === "exposed");
  const presentPaths = r.paths.filter((p) => p.verdict === "present");
  const waybackRows = (r.wayback?.endpoints ?? []).slice(0, 15);

  const lines: string[] = [];
  lines.push(`root = Stack([target, stats, subs, ports, web, expose, intel, sec, path, follow])`);
  lines.push(
    `target = TargetHeader(${q(r.domain)}, ${q(r.ip || "unresolved")}, ${q(r.http?.server || r.tls?.issuer || "unknown")}, ${q(fmtDate(r.scannedAt))})`,
  );

  const stat = (name: string, label: string, value: string, tone: string) =>
    `${name} = ReconStat(${q(label)}, ${q(value)}, ${q(tone)})`;

  lines.push(`stats = Stack([s1, s2, s3, s4, s5, s6])`);
  lines.push(stat("s1", "Live subdomains", String(r.subdomains.length), "neutral"));
  lines.push(
    stat("s2", "Open ports", `${openPorts.length} open / ${confirmed.length} confirmed`, confirmed.length > 4 ? "warn" : "good"),
  );
  lines.push(
    stat("s3", "Findings", String(r.findings.length), r.findings.length === 0 ? "good" : riskyOpen ? "bad" : "warn"),
  );
  lines.push(
    stat("s4", "TLS days left", r.tls ? String(Math.max(0, r.tls.daysLeft)) : "n/a", r.tls ? (r.tls.daysLeft > 30 ? "good" : "bad") : "neutral"),
  );
  lines.push(
    stat("s5", "Exposed paths", `${exposedPaths.length} exposed / ${presentPaths.length} leads`, exposedPaths.length > 0 ? "bad" : "good"),
  );
  lines.push(stat("s6", "Edge / WAF", r.waf.length ? r.waf.map((w) => w.name).join(", ").slice(0, 24) : "none detected", r.waf.length ? "warn" : "neutral"));

  // Subdomain sweep
  const subs = r.subdomains.slice(0, 25);
  lines.push(`subs = Stack([subsHead, subsTable])`);
  lines.push(
    `subsHead = TextContent(${q(`Subdomain sweep: ${subs.length} live host${subs.length === 1 ? "" : "s"} (of 100 labels probed)`)})`,
  );
  lines.push(
    `subsTable = SubdomainTable([${subs.map((s) => q(s.host)).join(", ")}], [${subs.map((s) => q(s.ip)).join(", ")}], [${subs
      .map((s) => q(s.status ? String(s.status) : "-"))
      .join(", ")}], [${subs.map((s) => q(s.title || s.cname || "")).join(", ")}])`,
  );

  // Ports: confirmed services first, unverified handshakes flagged.
  const shownPorts = [...openPorts].sort((a, b) => Number(b.verified) - Number(a.verified)).slice(0, 16);
  lines.push(`ports = Stack([portsHead, portsGrid])`);
  lines.push(
    `portsHead = TextContent(${q(`Top-port scan: ${openPorts.length} open of ${r.ports.length} probed, ${confirmed.length} service-confirmed`)})`,
  );
  const tileNames = shownPorts.map((_, i) => `pt${i}`);
  lines.push(`portsGrid = PortGrid([${tileNames.join(", ")}])`);
  shownPorts.forEach((p, i) => {
    const state = p.verified ? "open" : "open?";
    const note = p.banner || (p.verified ? "" : "handshake only, no answer");
    lines.push(`pt${i} = PortTile(${p.port}, ${q(p.service)}, ${q(state)}, ${q(note)})`);
  });

  // Web stack
  lines.push(`web = Stack([webHead, webStack])`);
  lines.push(`webHead = TextContent(${q(`Web fingerprint: ${r.http ? `${r.http.status} on ${r.http.finalUrl}` : "no HTTP response"}`)})`);
  lines.push(`webStack = WebStack([${(r.http?.techHints ?? []).slice(0, 10).map((t) => q(t)).join(", ") || q("none detected")}])`);

  // Sensitive paths
  const shownPaths = [...exposedPaths, ...presentPaths].slice(0, 14);
  if (shownPaths.length > 0) {
    lines.push(`expose = Stack([exposeHead, exposeTable])`);
    lines.push(
      `exposeHead = TextContent(${q(`Sensitive-path probe: ${exposedPaths.length} signature-verified exposure(s), ${presentPaths.length} unverified lead(s)`)})`,
    );
    lines.push(
      `exposeTable = PathTable([${shownPaths.map((p) => q(p.path)).join(", ")}], [${shownPaths
        .map((p) => q(p.label))
        .join(", ")}], [${shownPaths.map((p) => q(p.verdict)).join(", ")}], [${shownPaths.map((p) => q(p.detail)).join(", ")}])`,
    );
  } else {
    lines.push(`expose = Stack([exposeHead])`);
    lines.push(`exposeHead = TextContent(${q("Sensitive-path probe: no exposures or leads from the standard list.")})`);
  }

  // Wayback historical endpoints
  if (waybackRows.length > 0) {
    lines.push(`intel = Stack([intelHead, intelTable])`);
    lines.push(
      `intelHead = TextContent(${q(`Wayback history: ${r.wayback?.total ?? 0} archived URL(s)${r.wayback?.interesting.length ? `, ${r.wayback.interesting.length} sensitive` : ""}`)})`,
    );
    lines.push(
      `intelTable = EndpointTable([${waybackRows.map((e) => q(e.url)).join(", ")}], [${waybackRows.map((e) => q(e.archived)).join(", ")}])`,
    );
  } else {
    lines.push(`intel = Stack([intelHead])`);
    lines.push(`intelHead = TextContent(${q("Wayback history: no archived URLs recovered for this domain.")})`);
  }

  // Findings
  const fRefs = r.findings.slice(0, 10).map((_, i) => `f${i}`);
  lines.push(`sec = Stack([secHead${fRefs.length ? ", " + fRefs.join(", ") : ""}, secNote])`);
  lines.push(`secHead = TextContent(${q(`Findings: ${r.findings.length}, worst severity: ${maxSev}`)})`);
  r.findings.slice(0, 10).forEach((f, i) => {
    lines.push(`f${i} = Finding(${q(f.severity)}, ${q(f.title)}, ${q(f.evidence)}, ${q(f.fix)})`);
  });
  if (fRefs.length === 0) {
    lines.push(`secNote = TextContent("No issues derived from this pass.")`);
  } else {
    lines.push(`secNote = TextContent("Derived from measured headers, banners, verified port state, and signature-matched content only.")`);
  }

  // Suggested attack path (from finding order)
  const pathSteps = [
    `Perimeter: ${r.domain} (${r.ip || "no IP"})`,
    ...r.findings.slice(0, 3).map((f) => f.title),
    "Foothold",
    "Escalate and pivot",
  ];
  lines.push(`path = AttackPath([${pathSteps.map((s) => q(s)).join(", ")}])`);

  // Follow-ups
  const report = reportMarkdown(r);
  lines.push(`follow = Stack([followHead, b1, b2])`);
  lines.push(`followHead = TextContent("Next moves")`);
  lines.push(`b1 = Button(${q(`Rescan ${r.domain}`)}, @ToAssistant(${q(`Rescan ${r.domain} now`)}))`);
  lines.push(`b2 = Button("Copy report", @CopyReport(${q(report)}))`);

  return lines.join("\n");
}

/** The screen shown when the message contains no domain. */
export function buildUsageLangProgram(): string {
  return [
    `root = Stack([target, stats, subs, path, follow])`,
    `target = TargetHeader("no target", "-", "-", "awaiting orders")`,
    `stats = Stack([s1, s2])`,
    `s1 = ReconStat("How to arm", "type: recon <domain>", "neutral")`,
    `s2 = ReconStat("Example", "recon scanme.nmap.org", "good")`,
    `subs = Stack([subsHead, subsTable])`,
    `subsHead = TextContent("Reconburn runs a live pass: DNS, subdomain sweep with HTTP titles, HTTP headers, TLS certificate, top-port scan with service verification, signature-verified sensitive paths, edge/WAF detection, CORS policy probe, SPF/DMARC mail analysis, Wayback historical endpoints.")`,
    `subsTable = SubdomainTable(["recon scanme.nmap.org"], ["authorized test host"], ["200"], ["nmap's official playground"])`,
    `path = AttackPath(["Type a domain", "Live recon runs", "The war room renders as it streams", "Tap a follow-up"])`,
    `follow = Stack([b1])`,
    `b1 = Button("Scan the demo target", @ToAssistant("recon scanme.nmap.org"))`,
  ].join("\n");
}

/** Stream a program statement by statement, so the UI builds up live. */
export async function* streamLang(program: string, delayMs = 45): AsyncGenerator<string> {
  const lines = program.split("\n");
  for (const line of lines) {
    yield line + "\n";
    await new Promise((res) => setTimeout(res, delayMs));
  }
}
