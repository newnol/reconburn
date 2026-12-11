"use client";

import { useMemo, useState } from "react";

type SortKey = "host" | "ip" | "status";

/**
 * Live subdomain table. The model supplies column arrays; the component adds
 * the interactions a recon table deserves: column sort and a quick filter.
 */
export function SubdomainTable({ hosts, ips, statuses, titles }: { hosts: string[]; ips: string[]; statuses: string[]; titles: string[] }) {
  const [sortKey, setSortKey] = useState<SortKey>("host");
  const [asc, setAsc] = useState(true);
  const [filter, setFilter] = useState("");

  const rows = useMemo(() => {
    const all = hosts.map((host, i) => ({
      host,
      ip: ips[i] ?? "",
      status: statuses[i] ?? "",
      title: titles[i] ?? "",
    }));
    const f = filter.trim().toLowerCase();
    const filtered = f ? all.filter((r) => `${r.host} ${r.ip} ${r.title}`.toLowerCase().includes(f)) : all;
    const sorted = [...filtered].sort((a, b) => String(a[sortKey]).localeCompare(String(b[sortKey]), undefined, { numeric: true }));
    return asc ? sorted : sorted.reverse();
  }, [hosts, ips, statuses, titles, sortKey, asc, filter]);

  const flip = (key: SortKey) => {
    if (key === sortKey) setAsc(!asc);
    else {
      setSortKey(key);
      setAsc(true);
    }
  };

  if (rows.length === 0) return <div className="rb-empty">No live subdomains from the standard wordlist.</div>;

  return (
    <div className="rb-table-wrap">
      <input
        className="rb-table-filter"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
        placeholder="filter hosts…"
        aria-label="Filter subdomains"
      />
      <table className="rb-table">
        <thead>
          <tr>
            <th onClick={() => flip("host")} className={sortKey === "host" ? "rb-sorted" : ""}>HOST</th>
            <th onClick={() => flip("ip")} className={sortKey === "ip" ? "rb-sorted" : ""}>IP</th>
            <th onClick={() => flip("status")} className={sortKey === "status" ? "rb-sorted" : ""}>STATUS</th>
            <th>TITLE</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.host}>
              <td className="rb-mono">{r.host}</td>
              <td className="rb-mono rb-dim">{r.ip || "-"}</td>
              <td>
                <span className={`rb-status-pill rb-status--${r.status.startsWith("2") || r.status.startsWith("3") ? "ok" : r.status && r.status !== "-" ? "warn" : "dim"}`}>
                  {r.status || "-"}
                </span>
              </td>
              <td className="rb-dim">{r.title || "-"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
