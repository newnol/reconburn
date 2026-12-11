"use client";

import { useMemo, useState } from "react";

const VERDICT_CLASS: Record<string, string> = {
  exposed: "rb-status--warn",
  present: "rb-status--ok",
  gone: "rb-status--dim",
};

/**
 * Sensitive-path probe results. The model supplies parallel column arrays;
 * the component adds a filter and verdict pills.
 */
export function PathTable({ paths, labels, verdicts, details }: { paths: string[]; labels: string[]; verdicts: string[]; details: string[] }) {
  const [filter, setFilter] = useState("");

  const rows = useMemo(() => {
    const all = paths.map((path, i) => ({
      path,
      label: labels[i] ?? "",
      verdict: verdicts[i] ?? "gone",
      detail: details[i] ?? "",
    }));
    const f = filter.trim().toLowerCase();
    return f ? all.filter((r) => `${r.path} ${r.label}`.toLowerCase().includes(f)) : all;
  }, [paths, labels, verdicts, details, filter]);

  if (rows.length === 0) return <div className="rb-empty">No sensitive paths answered.</div>;

  return (
    <div className="rb-table-wrap">
      <input
        className="rb-table-filter"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        placeholder="filter paths…"
        aria-label="Filter paths"
      />
      <table className="rb-table">
        <thead>
          <tr>
            <th>PATH</th>
            <th>WHAT</th>
            <th>VERDICT</th>
            <th>DETAIL</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.path}>
              <td className="rb-mono">{r.path}</td>
              <td>{r.label}</td>
              <td>
                <span className={`rb-status-pill ${VERDICT_CLASS[r.verdict] ?? "rb-status--dim"}`}>{r.verdict.toUpperCase()}</span>
              </td>
              <td className="rb-dim">{r.detail}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
