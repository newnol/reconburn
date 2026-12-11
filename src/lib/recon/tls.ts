import tls from "node:tls";
import type { TlsInfo } from "./types";

/** Grab the TLS certificate of the target on 443. */
export async function probeTls(domain: string): Promise<TlsInfo | null> {
  return new Promise((resolve) => {
    let settled = false;
    const socket = tls.connect({ host: domain, port: 443, servername: domain, timeout: 5000, rejectUnauthorized: false });
    const finish = (info: TlsInfo | null) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(info);
    };
    socket.once("secureConnect", () => {
      try {
        const cert = socket.getPeerCertificate();
        if (!cert || !cert.valid_to) return finish(null);
        const first = (v: string | string[] | undefined): string | undefined =>
          Array.isArray(v) ? v[0] : v;
        const daysLeft = Math.floor((new Date(cert.valid_to).getTime() - Date.now()) / 86_400_000);
        finish({
          subject: first(cert.subject?.CN) ?? domain,
          issuer: first(cert.issuer?.O) ?? first(cert.issuer?.CN) ?? "",
          validFrom: cert.valid_from ?? "",
          validTo: cert.valid_to,
          daysLeft,
          sanCount: Array.isArray(cert.subjectaltname) ? cert.subjectaltname.split(",").length : 0,
        });
      } catch {
        finish(null);
      }
    });
    socket.once("timeout", () => finish(null));
    socket.once("error", () => finish(null));
  });
}
