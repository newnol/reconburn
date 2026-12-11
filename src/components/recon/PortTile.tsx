export function PortTile({ port, service, state, banner }: { port: number; service: string; state: string; banner: string }) {
  const open = state === "open";
  return (
    <div className={`rb-port ${open ? "rb-port--open" : "rb-port--closed"}`} title={banner || undefined}>
      <div className="rb-port__num">{port}</div>
      <div className="rb-port__svc">{service}</div>
      <div className="rb-port__state">{open ? "OPEN" : "CLOSED"}</div>
      {banner ? <div className="rb-port__banner">{banner.slice(0, 40)}</div> : null}
    </div>
  );
}
