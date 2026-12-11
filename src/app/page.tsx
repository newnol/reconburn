"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { Renderer } from "@openuidev/react-lang";
import { ThemeProvider, createTheme } from "@openuidev/react-ui";

import { library } from "@/lib/library";

interface Msg {
  role: "user" | "assistant";
  content: string;
}

const STARTERS = [
  "recon scanme.nmap.org",
  "recon example.com",
  "what can you do?",
];

const warRoomDark = createTheme({
  background: "#0c1016",
  foreground: "#c7d3dd",
  textNeutralPrimary: "#c7d3dd",
  textNeutralSecondary: "#647482",
  interactiveAccentDefault: "#3ddc84",
  interactiveAccentHover: "#5ce89a",
  textAccentPrimary: "#04170c",
  borderDefault: "#1c2632",
  radiusM: "8px",
});

export default function Page() {
  const [messages, setMessages] = useState<Msg[]>([]);
  const [input, setInput] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [gateway, setGateway] = useState<boolean | null>(null);
  const [error, setError] = useState("");
  const abortRef = useRef<AbortController | null>(null);
  const bottomRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    fetch("/api/scan")
      .then((r) => r.json())
      .then((d) => setGateway(Boolean(d.gateway)))
      .catch(() => setGateway(false));
  }, []);

  useEffect(() => {
    bottomRef.current?.scrollIntoView({ behavior: "smooth", block: "end" });
  }, [messages]);

  const send = useCallback(
    async (text: string) => {
      const message = text.trim();
      if (!message || streaming) return;

      setError("");
      const history = messages.slice(-6);
      const next: Msg[] = [...messages, { role: "user", content: message }, { role: "assistant", content: "" }];
      setMessages(next);
      setInput("");
      setStreaming(true);

      const controller = new AbortController();
      abortRef.current = controller;

      try {
        const res = await fetch("/api/scan", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message, authorized, history }),
          signal: controller.signal,
        });

        if (!res.ok) {
          const detail = await res.json().catch(() => ({ error: `HTTP ${res.status}` }));
          throw new Error(detail.error ?? `HTTP ${res.status}`);
        }

        const reader = res.body!.getReader();
        const decoder = new TextDecoder();
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          const chunk = decoder.decode(value, { stream: true });
          setMessages((prev) => {
            const copy = [...prev];
            const last = copy[copy.length - 1];
            copy[copy.length - 1] = { ...last, content: last.content + chunk };
            return copy;
          });
        }
      } catch (e) {
        if ((e as Error).name !== "AbortError") {
          setError(e instanceof Error ? e.message : "Scan failed");
          setMessages((prev) => {
            const copy = [...prev];
            if (copy.length && copy[copy.length - 1].content === "") copy.pop();
            return copy;
          });
        }
      } finally {
        setStreaming(false);
        abortRef.current = null;
      }
    },
    [messages, streaming, authorized],
  );

  /* Renderer events: follow-up buttons, links, custom actions. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const handleAction = useCallback(
    (event: any) => {
      if (event.type === "continue_conversation") {
        const msg = event.humanFriendlyMessage || event.params?.text || "";
        if (msg) void send(msg);
        return;
      }
      if (event.type === "open_url" && event.params?.url) {
        window.open(event.params.url, "_blank", "noopener");
        return;
      }
      if (event.type === "CopyReport" && event.params?.text) {
        void navigator.clipboard.writeText(event.params.text);
      }
    },
    [send],
  );

  const stop = () => abortRef.current?.abort();

  return (
    <ThemeProvider mode="dark" darkTheme={warRoomDark}>
      <div className="rb-shell" id="rb-shell">
        <header className="rb-topbar">
          <div className="rb-logo">
            <span className="rb-logo__name">RECONBURN</span>
            <span className="rb-logo__tag">recon answers as war rooms, not walls of text</span>
          </div>
          <span className={`rb-mode ${gateway ? "rb-mode--gateway" : "rb-mode--offline"}`}>
            {gateway === null ? "BOOTING…" : gateway ? "OPENUI GATEWAY" : "OFFLINE TACTICIAN"}
          </span>
        </header>

        <main className="rb-thread">
          {messages.length === 0 && (
            <div className="rb-welcome">
              <h1 className="rb-welcome__title">BURN THE CHAT</h1>
              <p className="rb-welcome__sub">
                Type a domain. A live recon pass runs (DNS, subdomain sweep, HTTP headers, TLS, top-port scan)
                and the answer streams in as a working war-room screen built with OpenUI.
                <br />
                Authorized targets only.
              </p>
              <div className="rb-starters">
                {STARTERS.map((s) => (
                  <button key={s} className="rb-starter" onClick={() => void send(s)}>
                    {s}
                  </button>
                ))}
              </div>
            </div>
          )}

          {messages.map((m, i) => (
            <div key={i} className={`rb-msg rb-msg--${m.role}`}>
              <div className="rb-msg__role">{m.role === "user" ? "OPERATOR" : "RECONBURN"}</div>
              {m.role === "user" ? (
                <div className="rb-user-text">{m.content}</div>
              ) : (
                <>
                  {m.content ? (
                    <Renderer
                      response={m.content}
                      library={library}
                      isStreaming={streaming && i === messages.length - 1}
                      onAction={handleAction}
                    />
                  ) : (
                    <span className="rb-streaming-note">RUNNING RECON</span>
                  )}
                  {m.content && (
                    <details className="rb-lang-toggle">
                      <summary>view OpenUI Lang</summary>
                      <pre>{m.content.replace(/^\]\]>openui:.*$/gm, "")}</pre>
                    </details>
                  )}
                </>
              )}
            </div>
          ))}

          {error && <div className="rb-error">{error}</div>}
          <div ref={bottomRef} />
        </main>

        <div className="rb-composer">
          <div className="rb-composer__inner">
            <div className="rb-composer__row">
              <input
                className="rb-input"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey) {
                    e.preventDefault();
                    void send(input);
                  }
                }}
                placeholder="recon <domain> — e.g. recon scanme.nmap.org"
                disabled={streaming}
                aria-label="Recon request"
              />
              {streaming ? (
                <button className="rb-stop" onClick={stop}>
                  ABORT
                </button>
              ) : (
                <button className="rb-send" onClick={() => void send(input)} disabled={!input.trim() || !authorized}>
                  BURN
                </button>
              )}
            </div>
            <div className="rb-composer__foot">
              <label className={`rb-auth ${authorized ? "rb-auth--ok" : ""}`}>
                <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
                I am authorized to test this target
              </label>
              <span>built with OpenUI · burn-the-chat buildathon</span>
            </div>
          </div>
        </div>
      </div>
    </ThemeProvider>
  );
}
