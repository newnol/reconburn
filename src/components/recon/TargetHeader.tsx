export function TargetHeader({ domain, ip, server, scannedAt }: { domain: string; ip: string; server: string; scannedAt: string }) {
  return (
    <div className="rb-target" data-scan={domain}>
      <div className="rb-target__main">
        <span className="rb-target__crosshair" aria-hidden />
        <div>
          <div className="rb-target__domain">{domain}</div>
          <div className="rb-target__meta">
            <span className="rb-chip">IP {ip}</span>
            <span className="rb-chip">{server}</span>
            <span className="rb-chip">{scannedAt}</span>
          </div>
        </div>
      </div>
      <div className="rb-target__status">TARGET LOCKED</div>
    </div>
  );
}
