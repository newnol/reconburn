import { generateSystemPrompt, type LibrarySpec } from "@openuidev/lang-core";
import OpenAI from "openai";

import { extractDomain, isValidDomain, runRecon } from "@/lib/recon/engine";
import { buildLangProgram, buildUsageLangProgram, streamLang } from "@/lib/lang-gen";
import { promptOptions } from "@/lib/prompt-options";

export const runtime = "nodejs";
export const maxDuration = 300;

const HISTORY_TURNS = 6;
const HISTORY_CHAR_CAP = 2500;
const RECON_DATA_CAP = 14000;

// Abuse controls for when the endpoint sits behind a public URL.
const RATE_WINDOW_MS = 5 * 60 * 1000;
const RATE_MAX_SCANS = 12;
const scanHits = new Map<string, number[]>();

function clientKey(request: Request): string {
  return (
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    request.headers.get("x-real-ip") ||
    "local"
  );
}

function rateLimited(key: string): boolean {
  const now = Date.now();
  const hits = (scanHits.get(key) ?? []).filter((t) => now - t < RATE_WINDOW_MS);
  if (hits.length >= RATE_MAX_SCANS) {
    scanHits.set(key, hits);
    return true;
  }
  hits.push(now);
  scanHits.set(key, hits);
  if (scanHits.size > 1000) {
    for (const [k, v] of scanHits) {
      if (v.every((t) => now - t >= RATE_WINDOW_MS)) scanHits.delete(k);
    }
  }
  return false;
}

/** Optional bearer-token gate: set RECONBURN_TOKEN to arm it. */
function authorizedRequest(request: Request): boolean {
  const token = process.env.RECONBURN_TOKEN;
  if (!token) return true;
  const header = request.headers.get("authorization") ?? "";
  const bearer = header.startsWith("Bearer ") ? header.slice(7) : "";
  const alt = request.headers.get("x-reconburn-token") ?? "";
  const query = new URL(request.url).searchParams.get("token") ?? "";
  const supplied = bearer || alt || query;
  return supplied.length > 0 && supplied === token;
}

interface ChatMessage {
  role: "user" | "assistant";
  content: string;
}

function sanitizeHistory(raw: unknown): ChatMessage[] {
  if (!Array.isArray(raw)) return [];
  return raw
    .filter((m): m is ChatMessage => {
      if (!m || typeof m !== "object") return false;
      const role = (m as ChatMessage).role;
      const content = (m as ChatMessage).content;
      return (role === "user" || role === "assistant") && typeof content === "string";
    })
    .slice(-HISTORY_TURNS)
    .map((m) => ({ role: m.role, content: m.content.slice(0, HISTORY_CHAR_CAP) }));
}

async function loadSpec(): Promise<LibrarySpec | null> {
  try {
    const mod = await import("@/generated/spec.json");
    return (mod.default ?? mod) as LibrarySpec;
  } catch {
    return null;
  }
}

function textStream(chunks: AsyncIterable<string>): Response {
  const encoder = new TextEncoder();
  const body = new ReadableStream<Uint8Array>({
    async start(controller) {
      for await (const chunk of chunks) {
        controller.enqueue(encoder.encode(chunk));
      }
      controller.close();
    },
  });
  return new Response(body, {
    headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-cache", "X-Accel-Buffering": "no" },
  });
}

/** GET: tells the UI whether Gateway mode is armed. */
export async function GET() {
  return Response.json({
    gateway: Boolean(process.env.THESYS_API_KEY),
    protected: Boolean(process.env.RECONBURN_TOKEN),
  });
}

export async function POST(request: Request) {
  if (!authorizedRequest(request)) {
    return Response.json({ error: "Unauthorized: supply the correct bearer token." }, { status: 401 });
  }

  let body: { message?: string; authorized?: boolean; history?: unknown };
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const message = typeof body.message === "string" ? body.message.slice(0, 2000) : "";
  if (!message.trim()) return Response.json({ error: "message is required" }, { status: 400 });

  const domain = extractDomain(message);

  // No target in the message: stream the usage screen, still as OpenUI Lang.
  // Nothing is scanned, so no authorization is needed.
  if (!domain || !isValidDomain(domain)) {
    return textStream(streamLang(buildUsageLangProgram()));
  }

  // A real target: require the operator to confirm authorization first.
  if (!body.authorized) {
    return Response.json({ error: "Confirm you are authorized to test this target before scanning." }, { status: 403 });
  }

  const key = clientKey(request);
  if (rateLimited(key)) {
    return Response.json({ error: "Rate limit: max 12 scans per 5 minutes." }, { status: 429 });
  }

  const apiKey = process.env.THESYS_API_KEY;

  const recon = await runRecon(domain);

  // Offline tactician mode: no key, the recon engine writes the Lang itself.
  if (!apiKey) {
    return textStream(streamLang(buildLangProgram(recon)));
  }

  // Gateway mode: the model burns the recon data into a screen.
  const spec = await loadSpec();
  if (!spec) {
    console.warn("[reconburn] library spec missing; run `npm run generate`. Falling back to offline tactician mode.");
    return textStream(streamLang(buildLangProgram(recon)));
  }

  const gateway = new OpenAI({ apiKey, baseURL: "https://api.thesys.dev/v1" });
  const model = process.env.THESYS_MODEL || "google/gemini-3.5-flash-free";
  const system = generateSystemPrompt({ cloud: true, library: spec, promptOptions });

  const compact = {
    domain: recon.domain,
    ip: recon.ip,
    scannedAt: recon.scannedAt,
    dns: recon.dns,
    wildcard: recon.wildcard,
    subdomains: recon.subdomains.slice(0, 25),
    http: recon.http,
    openPorts: recon.ports.filter((p) => p.state === "open"),
    tls: recon.tls,
    findings: recon.findings,
    errors: recon.errors,
  };

  const userContent =
    `The recon engine just finished a live authorized pass. Render the war room for this data.\n\n` +
    `USER REQUEST: ${message}\n\n` +
    `RECON DATA (JSON):\n${JSON.stringify(compact).slice(0, RECON_DATA_CAP)}`;

  const history = sanitizeHistory(body.history).map((m) => ({
    role: m.role,
    content: m.content.replace(/^\]>openui:.*$/gm, "").slice(0, HISTORY_CHAR_CAP),
  }));

  try {
    const completion = await gateway.chat.completions.create(
      {
        model,
        stream: true,
        messages: [
          { role: "system", content: system },
          ...history,
          { role: "user", content: userContent },
        ],
      },
      { signal: request.signal },
    );

    async function* deltas(): AsyncGenerator<string> {
      for await (const chunk of completion) {
        const text = chunk.choices?.[0]?.delta?.content;
        if (typeof text === "string" && text.length > 0) yield text;
      }
    }
    return textStream(deltas());
  } catch (error) {
    const err = error as { status?: number; message?: string };
    // Gateway refused: degrade gracefully to the offline tactician.
    console.warn(`[reconburn] gateway call failed (${err.status ?? "?"}): ${err.message ?? "unknown"}`);
    const note = `# Gateway unavailable (${err.status ?? "network"}). Offline tactician mode engaged.\n`;
    async function* fallback(): AsyncGenerator<string> {
      yield note;
      for await (const chunk of streamLang(buildLangProgram(recon))) yield chunk;
    }
    return textStream(fallback());
  }
}
