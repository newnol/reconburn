import { Resolver } from "node:dns/promises";
import type { Finding, MailInfo } from "./types";

const RESOLVE_TIMEOUT_MS = 4000;

function withTimeout<T>(p: Promise<T>, ms: number, fallback: T): Promise<T> {
  return Promise.race([
    p.catch(() => fallback),
    new Promise<T>((resolve) => setTimeout(() => resolve(fallback), ms)),
  ]);
}

/** Analyze SPF and DMARC for email-spoofing exposure. Pure DNS, one extra lookup. */
export async function analyzeMail(domain: string, txtRecords: string[]): Promise<MailInfo> {
  const spf = txtRecords.find((t) => t.toLowerCase().startsWith("v=spf1")) ?? "";

  let dmarc = "";
  try {
    const resolver = new Resolver();
    const rows = await withTimeout(resolver.resolveTxt(`_dmarc.${domain}`), RESOLVE_TIMEOUT_MS, [] as string[][]);
    dmarc = rows.map((chunks) => chunks.join("")).find((t) => t.toLowerCase().startsWith("v=dmarc1")) ?? "";
  } catch {
    // No DMARC record at all.
  }

  const policy = /p=(none|quarantine|reject)/i.exec(dmarc)?.[1]?.toLowerCase() ?? "";
  const issues: Finding[] = [];

  if (!spf) {
    issues.push({
      severity: "medium",
      title: "No SPF record: the domain can be spoofed by any mail server",
      evidence: `No TXT record starting with v=spf1 was found for ${domain}. Receivers have no list of legitimate sending IPs.`,
      fix: `Publish an SPF record for ${domain} listing your real senders and ending in -all.`,
    });
  } else if (/\s\+all(\s|$)/.test(spf) || /\s\?all(\s|$)/.test(spf)) {
    issues.push({
      severity: "high",
      title: "SPF all-mechanism is permissive: spoofing passes",
      evidence: `The SPF record for ${domain} ends with a pass-all or neutral-all mechanism, so any server may send mail as this domain.`,
      fix: "Replace the permissive all mechanism with -all.",
    });
  } else if (/\s~all(\s|$)/.test(spf)) {
    issues.push({
      severity: "low",
      title: "SPF ends in soft-fail (~all)",
      evidence: `The SPF record for ${domain} ends in ~all, which many receivers treat as a pass for spoofed mail.`,
      fix: "Tighten to -all once all legitimate senders are listed.",
    });
  }

  if (!dmarc) {
    issues.push({
      severity: "medium",
      title: "No DMARC record: receivers have no spoofing policy",
      evidence: `No TXT record at _dmarc.${domain}. Nothing tells receivers what to do with mail that fails SPF/DKIM.`,
      fix: `Publish a DMARC record at _dmarc.${domain}, starting at p=none with rua reporting, then move to quarantine and reject.`,
    });
  } else if (policy === "none") {
    issues.push({
      severity: "low",
      title: "DMARC policy is p=none: monitoring only",
      evidence: `The DMARC record for ${domain} sets p=none, so failing mail is still delivered.`,
      fix: "Move to p=quarantine, then p=reject, once reports look clean.",
    });
  }

  return { spf, dmarc, dmarcPolicy: policy, issues };
}
