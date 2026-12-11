"use client";

import { useMemo, useState } from "react";

/**
 * Historical endpoints pulled from the Wayback Machine. Parallel arrays of
 * URLs and archive dates; the component adds a filter.
 */
export function EndpointTable({ urls, dates }: { urls: string[]; dates: string[] }) {
  const [filter, setFilter] = useState("");

  const rows = useMemo(() => {
    const all = urls.map((url, i) => ({ url, date: dates[i] ?? "" }));
    const f = filter.trim().toLowerCase();
    return f ? all.filter((r) => r.url.toLowerCase().includes(f)) : all;
  }, [urls, dates, filter]);

  if (rows.length === 0) return <div className="rb-empty">No archived endpoints found.</div>;

  return (
    <div className="rb-table-wrap">
      <input
        className="rb-table-filter"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        placeholder="filter endpoints…"
        aria-label="Filter endpoints"
      />
      <table className="rb-table">
        <thead>
          <tr>
            <th>ARCHIVED URL</th>
            <th>LAST SEEN</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.url}>
              <td className="rb-mono">{r.url}</td>
              <td className="rb-dim">{r.date}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
