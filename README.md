# Reconburn

**The recon war room that burns the chat.**

Type a domain. Reconburn runs a live, authorized recon pass (DNS records, subdomain sweep, HTTP header probe, TLS certificate grab, top-port TCP scan, signature-verified sensitive-path probe, edge/WAF detection, CORS policy probe, SPF/DMARC mail analysis, Wayback Machine historical endpoints) and the answer streams in as a **working war-room screen**, not a wall of text. Built with [OpenUI](https://github.com/thesysdev/openui) for the Burn the Chat buildathon.

```
Typical AI chat                         Reconburn
───────────────────────────────         ──────────────────────────────────
"Certainly! I found 12 subdomains,      [ TARGET LOCKED: scanme.nmap.org ]
several open ports, and 2 findings.     12 live hosts · 3 open · 2 findings
The first subdomain is www... the       [ subdomain table, sortable, filterable ]
second is mail...                       [ port tiles: 22 ssh OPEN, 80 http OPEN ]
Let me know if you would like           [ finding cards, severity-ranked ]
me to elaborate on any of these..."     [ attack path: perimeter → foothold ]
                                        [ Rescan ]  [ Deep pass on www ]
```

## How it works

1. The operator types `recon <domain>` and confirms they are authorized to test the target.
2. The server runs the recon engine: pure Node, no external binaries. DNS lookups, a 100-word subdomain sweep with wildcard detection, an HTTP/HTTPS header probe with tech fingerprinting, a TLS certificate grab, a TCP connect scan of the top 32 ports with per-service verification, a sensitive-path probe with content-signature verification (a 200 alone is never an exposure), edge/WAF detection from measured headers, a CORS policy probe with a foreign Origin, SPF/DMARC mail analysis, and Wayback Machine historical endpoints. Findings are derived by honest, header-level heuristics (no invented CVEs).
3. The answer is **OpenUI Lang**, streamed statement by statement:
   - **Gateway mode** (with `THESYS_API_KEY`): the recon data goes to the model through OpenUI Gateway, which validates the streamed Lang against the component library while it streams. The model burns the data into the right screen.
   - **Offline tactician mode** (no key): the recon engine itself writes the OpenUI Lang program from the live scan data. Zero keys, still a real generative-UI stream: the interface language is the contract, whoever writes it.
4. The browser renders the stream with a custom component library: `TargetHeader`, `ReconStat`, `SubdomainTable` (client-side sort + filter), `PortTile`/`PortGrid`, `WebStack`, `PathTable`, `EndpointTable`, `Finding`, `AttackPath`, plus the built-in OpenUI components (`Stack`, `TextContent`, `Button`, charts, tables, forms).
5. Follow-up buttons fire `@ToAssistant` back into the agent; `@CopyReport` copies the report to the clipboard. Every screen can be inspected as raw OpenUI Lang via the "view OpenUI Lang" toggle.

## Quick start

```bash
npm install
cp .env.example .env.local   # optional: add THESYS_API_KEY for Gateway mode
npm run dev
```

Open http://localhost:3000. Without a key the app runs fully in offline tactician mode.

Or with Docker, on port 8081:

```bash
docker compose up --build   # then open http://localhost:8081
```

Get a free Gateway key (optional): `npx @openuidev/cli@latest generate-api-key` or [Thesys Console](https://console.thesys.dev/keys). Free models (ids ending in `-free`) need no credits.

Try the demo target first: `recon scanme.nmap.org` (Nmap's official scan playground) or `recon example.com`.

## The component library

`src/lib/library.tsx` extends the built-in `openuiLibrary` with the war-room components. The model only ever sees the generated spec; the browser renders with the same library, so stored responses keep working. Regenerate the spec after changing the library:

```bash
npm run generate   # runs automatically before dev/build
```

## Project layout

```
src/
  app/
    page.tsx                 war-room chat UI (Renderer + streaming reader)
    api/scan/route.ts        recon + OpenUI Lang streaming (Gateway or offline)
    globals.css              war-room theme
  lib/
    library.tsx              OpenUI component library (spec source)
    prompt-options.ts        preamble, rules, example program
    lang-gen.ts              offline generator: ReconResult → OpenUI Lang
    recon/
      engine.ts              orchestrates one authorized pass
      dns.ts                 resolve, wildcard detect, subdomain sweep
      http.ts                header probe, cookies, tech fingerprint
      ports.ts               top-32 TCP scan with per-service verification
      tls.ts                 certificate subject/issuer/expiry
      paths.ts               sensitive-path probe with content signatures
      waf.ts                 edge/WAF detection from response headers
      cors.ts                CORS policy probe with a foreign Origin
      mail.ts                SPF/DMARC email-spoofing analysis
      wayback.ts             Wayback Machine historical endpoints
      findings.ts            severity-ranked heuristics
  components/recon/          the war-room React components
```

## Demo script (60s video)

1. 0:00 — Cold start, offline mode badge visible. Type `recon scanme.nmap.org`, check the authorization box, hit BURN.
2. 0:05 — Recon runs; the screen builds up while it streams: TargetHeader locks on, stat tiles fill in, the subdomain table, port tiles, finding cards, attack path.
3. 0:30 — Click a table header to sort, type in the filter box. Click "view OpenUI Lang" to show the raw streamed language.
4. 0:40 — Click "Copy report", paste into a text editor. Click a follow-up button and watch the next screen stream.
5. 0:55 — End on the tagline: recon answers as war rooms, not walls of text.

## Honest port verification

A bare TCP handshake proves nothing: transparent proxies, firewalls, and tarpits happily accept connections on behalf of the real target. Reconburn verifies every open port at the protocol layer before believing it:

- Greeting protocols (SSH, FTP, SMTP, MySQL, VNC, ...) must send a banner.
- HTTP(S) services get a real HEAD request (TLS handshake for 443/8443) and must answer with a status line.
- Silent protocols (SMB, RDP, PostgreSQL, ...) are reported as open? - handshake only, unverified.

Confirmed services light up as open; everything else is flagged open? with the reason on the tile, and findings for unverified ports are capped at low severity. No more phantom criticals behind a filtering proxy.

## Honest path verification

The same discipline applies to sensitive paths (`/.git/HEAD`, `/.env`, `phpinfo.php`, backup archives, ...). A 200 response alone proves nothing: SPA catch-alls and soft-404 pages answer 200 for everything. Reconburn only calls a path exposed when the body matches the expected content signature (`ref: refs/` for a Git HEAD, `KEY=value` for an env file, `PK` for a zip, ...). Redirects and auth walls are reported as unverified leads, never exposures.

## Environment variables

| Variable | Default | Effect |
| --- | --- | --- |
| THESYS_API_KEY | unset | Gateway mode. Without it, the offline tactician writes the screens. |
| THESYS_MODEL | google/gemini-3.5-flash-free | Gateway model id. |
| RECONBURN_TOKEN | unset | Arms bearer-token auth on /api/scan (Authorization: Bearer <token>). Use it whenever the app sits on a public URL. |
| RECONBURN_ALLOW_PRIVATE | unset | When 1, allows scanning private/reserved IPs (lab targets). Refused by default so a public deployment cannot be abused as an SSRF pivot. |

Scans are also rate-limited to 12 per 5 minutes per client IP.
## Responsible use

Reconburn only runs passive DNS/HTTP/TLS queries and a TCP connect scan against the domain you explicitly type, after you confirm authorization. Scan targets you own or have written permission to test. The findings are header-level heuristics for triage, not a vulnerability assessment.

## Credits

- [OpenUI](https://github.com/thesysdev/openui) — the open standard for generative UI.
- [Burn the Chat buildathon](https://www.burnthechat.com/) — the reason this exists.

## License

MIT
