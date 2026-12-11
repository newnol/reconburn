import type { CorsInfo } from "./types";

const UA = "Reconburn/0.3 (authorized recon)";
const PROBE_TIMEOUT_MS = 6000;
/** A deliberately hostile-looking origin: if the server reflects it, any site can read responses. */
const EVIL_ORIGIN = "https://reconburn-cors-probe.example";

/** Probe for a permissive CORS policy by sending a foreign Origin header. */
export async function probeCors(origin: string): Promise<CorsInfo | null> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
    const res = await fetch(origin, {
      signal: controller.signal,
      headers: { "user-agent": UA, origin: EVIL_ORIGIN },
    });
    clearTimeout(timer);
    const acao = res.headers.get("access-control-allow-origin") ?? "";
    const acac = res.headers.get("access-control-allow-credentials") ?? "";
    const reflected = acao.toLowerCase() === EVIL_ORIGIN.toLowerCase();
    const wildcard = acao === "*";
    return {
      tested: true,
      acao,
      acac,
      wildcard,
      reflected,
      vulnerable: wildcard || reflected,
    };
  } catch {
    return null;
  }
}
