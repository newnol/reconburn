const SEV_CLASS: Record<string, string> = {
  critical: "rb-sev--critical",
  high: "rb-sev--high",
  medium: "rb-sev--medium",
  low: "rb-sev--low",
  info: "rb-sev--info",
};

export function Finding({ severity, title, evidence, fix }: { severity: string; title: string; evidence: string; fix: string }) {
  return (
    <div className={`rb-finding ${SEV_CLASS[severity] ?? "rb-sev--info"}`}>
      <div className="rb-finding__head">
        <span className="rb-finding__sev">{(severity || "info").toUpperCase()}</span>
        <span className="rb-finding__title">{title}</span>
      </div>
      <div className="rb-finding__evidence">{evidence}</div>
      <div className="rb-finding__fix">
        <span className="rb-finding__fix-label">FIX</span> {fix}
      </div>
    </div>
  );
}
