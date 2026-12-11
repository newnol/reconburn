import type { PathResult, Severity } from "./types";

const UA = "Reconburn/0.3 (authorized recon)";
const PATH_TIMEOUT_MS = 6000;
const CONCURRENCY = 6;

interface PathSpec {
  path: string;
  label: string;
  severity: Severity;
  fix: string;
  /** Content signature that must match before a path counts as exposed. */
  signature?: RegExp;
  /** True when a bare 200 without a signature is still worth a row. */
  soft?: boolean;
}

/** High-value sensitive paths, checked with content signatures so a soft-404
 *  or a redirect can never fake an exposure. */
const PATHS: PathSpec[] = [
  {
    path: "/.git/HEAD",
    label: "Git repository",
    severity: "critical",
    fix: "Remove the .git directory from the web root and deny dotfiles at the proxy. Assume the history is leaked; rotate any secrets it contains.",
    signature: /^ref:\s*refs\//,
  },
  {
    path: "/.git/config",
    label: "Git config",
    severity: "critical",
    fix: "Remove the .git directory from the web root and deny dotfiles at the proxy. Rotate any credentials referenced in the config.",
    signature: /\[core\]/,
  },
  {
    path: "/.env",
    label: "Environment file",
    severity: "critical",
    fix: "Never serve dotfiles. Move secrets out of the web root and rotate every key in the file immediately.",
    signature: /^[A-Z_][A-Z0-9_]*=/m,
  },
  {
    path: "/phpinfo.php",
    label: "phpinfo page",
    severity: "high",
    fix: "Delete the phpinfo script; it discloses versions, paths, and environment variables.",
    signature: /phpinfo\(\)|PHP Version/i,
  },
  {
    path: "/web.config",
    label: "IIS config",
    severity: "high",
    fix: "Serve configuration files outside the web root or deny them at the server level.",
    signature: /<configuration/,
  },
  {
    path: "/backup.zip",
    label: "Backup archive",
    severity: "high",
    fix: "Delete the archive from the web root and never stage backups under the docroot.",
    signature: /^PK/,
  },
  {
    path: "/server-status",
    label: "Apache server-status",
    severity: "medium",
    fix: "Restrict mod_status to localhost or an internal network.",
    signature: /Apache Server (Status|Satus)/i,
  },
  {
    path: "/.htaccess",
    label: "htaccess",
    severity: "medium",
    fix: "Deny dotfiles at the server level; htaccess can leak rewrite rules and auth hints.",
    signature: /(RewriteEngine|AuthType|Require)/,
  },
  {
    path: "/.svn/entries",
    label: "SVN metadata",
    severity: "medium",
    fix: "Remove the .svn directory from deployments; it reconstructs the full source tree.",
    signature: /^(dir|file|\d)/m,
  },
  {
    path: "/composer.json",
    label: "Composer manifest",
    severity: "low",
    fix: "Do not deploy composer.json to the web root; it maps the exact dependency set.",
    signature: /"(require|autoload)"/,
  },
  {
    path: "/.DS_Store",
    label: "DS_Store",
    severity: "low",
    fix: "Strip macOS metadata files from deployments; they leak directory and file names.",
    signature: /Bud1/,
  },
  {
    path: "/admin",
    label: "Admin interface",
    severity: "info",
    fix: "Ensure the admin surface is authenticated, rate-limited, and ideally network-restricted.",
    soft: true,
  },
  {
    path: "/robots.txt",
    label: "robots.txt",
    severity: "info",
    fix: "Never use robots.txt to hide sensitive paths; it is a public attack-surface map.",
    soft: true,
  },
];

async function probeOne(origin: string, spec: PathSpec): Promise<PathResult> {
  const base: PathResult = { path: spec.path, label: spec.label, status: 0, verdict: "gone", severity: spec.severity, detail: "", fix: spec.fix };
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), PATH_TIMEOUT_MS);
    const res = await fetch(`${origin}${spec.path}`, {
      redirect: "manual",
      signal: controller.signal,
      headers: { "user-agent": UA, accept: "*/*" },
    });
    clearTimeout(timer);
    const status = res.status;
    if (status >= 200 && status < 304) {
      const body = await res.text().catch(() => "");
      const head = body.slice(0, 4096);
      if (spec.signature && spec.signature.test(head)) {
        return { ...base, status, verdict: "exposed", detail: `content signature matched (status ${status})` };
      }
      if (spec.soft) {
        return { ...base, status, verdict: "present", detail: `status ${status}, content not verified` };
      }
      if (status < 300) {
        // A 200 without the expected signature is usually a soft-404 or SPA catch-all.
        return { ...base, status, verdict: "gone", detail: `status ${status} but content did not match the expected signature` };
      }
      return { ...base, status, verdict: "present", detail: `status ${status} (redirect or auth wall)` };
    }
    return { ...base, status, verdict: "gone", detail: `status ${status}` };
  } catch {
    return { ...base, detail: "request failed" };
  }
}

/** Probe sensitive paths against the live origin, signature-verified. */
export async function probePaths(origin: string): Promise<PathResult[]> {
  const results: PathResult[] = [];
  let cursor = 0;
  async function worker() {
    while (cursor < PATHS.length) {
      const spec = PATHS[cursor++];
      results.push(await probeOne(origin, spec));
    }
  }
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  const order: Record<PathResult["verdict"], number> = { exposed: 0, present: 1, gone: 2 };
  return results.sort((a, b) => order[a.verdict] - order[b.verdict] || a.path.localeCompare(b.path));
}
