import net from "node:net";
import tls from "node:tls";
import type { PortResult } from "./types";

const TOP_PORTS: { port: number; service: string }[] = [
  { port: 21, service: "ftp" },
  { port: 22, service: "ssh" },
  { port: 23, service: "telnet" },
  { port: 25, service: "smtp" },
  { port: 53, service: "domain" },
  { port: 80, service: "http" },
  { port: 110, service: "pop3" },
  { port: 111, service: "rpcbind" },
  { port: 135, service: "msrpc" },
  { port: 139, service: "netbios" },
  { port: 143, service: "imap" },
  { port: 443, service: "https" },
  { port: 445, service: "smb" },
  { port: 993, service: "imaps" },
  { port: 995, service: "pop3s" },
  { port: 1433, service: "mssql" },
  { port: 1521, service: "oracle" },
  { port: 2049, service: "nfs" },
  { port: 2222, service: "ssh-alt" },
  { port: 3000, service: "node-dev" },
  { port: 3306, service: "mysql" },
  { port: 3389, service: "rdp" },
  { port: 5432, service: "postgres" },
  { port: 5900, service: "vnc" },
  { port: 6379, service: "redis" },
  { port: 8000, service: "http-alt" },
  { port: 8080, service: "http-proxy" },
  { port: 8443, service: "https-alt" },
  { port: 8888, service: "http-alt2" },
  { port: 9090, service: "websm" },
  { port: 5985, service: "winrm" },
  { port: 27017, service: "mongodb" },
];

/** Services that greet the client with a banner before any input. */
const GREET_PORTS = new Set([21, 22, 23, 25, 110, 143, 993, 995, 2222, 3306, 5900]);
/** Plain-HTTP services: send a HEAD and expect an answer. */
const HTTP_PORTS = new Set([80, 3000, 8000, 8080, 8888, 9090, 5985]);
/** TLS-HTTP services: handshake then HEAD. */
const HTTPS_PORTS = new Set([443, 8443]);
/** Silent protocols we can only reach at the TCP layer. */
const WRITE_PROBE: Record<number, string> = { 6379: "PING\r\n" };

const CONNECT_TIMEOUT_MS = 1500;
const RESPONSE_TIMEOUT_MS = 1200;

function headRequest(host: string): string {
  return `HEAD / HTTP/1.0\r\nHost: ${host}\r\nUser-Agent: Reconburn/0.2 (authorized recon)\r\nConnection: close\r\n\r\n`;
}

/**
 * Scan one port. "open" means the TCP handshake completed. "verified" means
 * the service actually answered: a greeting banner, a protocol response, or
 * an HTTP status line. A handshake without any answer is the classic
 * signature of a transparent proxy or tarpitting firewall accepting on
 * behalf of the target, so it is reported but never treated as confirmed.
 */
function scanPort(ip: string, port: number, service: string, domain: string): Promise<PortResult> {
  const useTls = HTTPS_PORTS.has(port);
  return new Promise((resolve) => {
    let settled = false;
    let banner = "";
    let verified = false;

    const finish = (state: "open" | "closed") => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve({ port, service, state, verified, banner: banner.slice(0, 80) });
    };

    const onAnswer = (d: Buffer) => {
      banner = d.toString("utf8").replace(/[\r\n]+/g, " ").trim();
      verified = true;
      finish("open");
    };

    const socket: net.Socket = useTls
      ? tls.connect({ host: ip, port, servername: domain, rejectUnauthorized: false })
      : new net.Socket();

    socket.setTimeout(CONNECT_TIMEOUT_MS);
    socket.once("error", () => finish("closed"));
    socket.once("timeout", () => finish("closed"));

    socket.once(useTls ? "secureConnect" : "connect", () => {
      socket.setTimeout(RESPONSE_TIMEOUT_MS);
      socket.once("data", onAnswer);
      socket.once("close", () => finish(verified ? "open" : "closed"));
      if (GREET_PORTS.has(port)) {
        // Greeting protocols speak first; just listen.
      } else if (HTTP_PORTS.has(port) || useTls) {
        socket.write(headRequest(domain));
      } else if (WRITE_PROBE[port]) {
        socket.write(WRITE_PROBE[port]);
      }
      // Silent protocols (SMB, RDP, postgres, ...): handshake only, stays unverified.
      setTimeout(() => finish("open"), RESPONSE_TIMEOUT_MS);
    });

    if (!useTls) socket.connect(port, ip);
  });
}

/** TCP connect scan of the top ports with per-service verification, concurrency-limited. */
export async function scanPorts(ip: string, domain: string, concurrency = 64): Promise<PortResult[]> {
  const results: PortResult[] = [];
  let cursor = 0;
  async function worker() {
    while (cursor < TOP_PORTS.length) {
      const entry = TOP_PORTS[cursor++];
      results.push(await scanPort(ip, entry.port, entry.service, domain));
    }
  }
  await Promise.all(Array.from({ length: concurrency }, worker));
  return results.sort((a, b) => a.port - b.port);
}
