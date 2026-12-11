import type { ReactNode } from "react";

export function PortGrid({ ports }: { ports: ReactNode }) {
  const count = Array.isArray(ports) ? ports.length : 0;
  if (count === 0) {
    return <div className="rb-empty">No open ports in this pass.</div>;
  }
  return <div className="rb-port-grid">{ports}</div>;
}
