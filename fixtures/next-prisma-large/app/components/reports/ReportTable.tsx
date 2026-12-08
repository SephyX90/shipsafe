"use client";

import { useEffect, useState } from "react";
import { formatHours } from "@/lib/format";

type GroupBy = "project" | "user";
type Row = { key: string; label: string | null; minutes: number; entries: number };

const SORT_OPTIONS = [
  { value: "minutes", label: "Hours" },
  { value: "entries", label: "Entries" },
  { value: "label", label: "Name" },
];

type ReportTableProps = {
  defaultFrom: string;
  defaultTo: string;
};

export function ReportTable({ defaultFrom, defaultTo }: ReportTableProps) {
  const [from, setFrom] = useState(defaultFrom);
  const [to, setTo] = useState(defaultTo);
  const [groupBy, setGroupBy] = useState<GroupBy>("project");
  const [sort, setSort] = useState("minutes");
  const [dir, setDir] = useState<"asc" | "desc">("desc");
  const [rows, setRows] = useState<Row[]>([]);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const params = new URLSearchParams({ from, to, groupBy, sort, dir });
    let cancelled = false;

    fetch(`/api/reports/time?${params}`)
      .then(async (res) => {
        const body = await res.json();
        if (cancelled) return;
        if (!res.ok) {
          setError(body.error ?? "Could not load the report");
          return;
        }
        setError(null);
        setRows(body.rows);
        setTotal(body.totalMinutes);
      })
      .catch(() => !cancelled && setError("Could not load the report"));

    return () => {
      cancelled = true;
    };
  }, [from, to, groupBy, sort, dir]);

  return (
    <div>
      <div className="form-inline">
        <input type="date" value={from} onChange={(e) => setFrom(e.target.value)} aria-label="From" />
        <input type="date" value={to} onChange={(e) => setTo(e.target.value)} aria-label="To" />
        <select value={groupBy} onChange={(e) => setGroupBy(e.target.value as GroupBy)} aria-label="Group by">
          <option value="project">By project</option>
          <option value="user">By person</option>
        </select>
        <select value={sort} onChange={(e) => setSort(e.target.value)} aria-label="Sort by">
          {SORT_OPTIONS.map((o) => (
            <option key={o.value} value={o.value}>
              {o.label}
            </option>
          ))}
        </select>
        <button type="button" className="btn btn-ghost" onClick={() => setDir(dir === "asc" ? "desc" : "asc")}>
          {dir === "asc" ? "Ascending" : "Descending"}
        </button>
      </div>

      {error ? (
        <p className="error">{error}</p>
      ) : (
        <table className="table">
          <thead>
            <tr>
              <th>{groupBy === "project" ? "Project" : "Person"}</th>
              <th className="num">Entries</th>
              <th className="num">Hours</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.key}>
                <td>{row.label ?? "—"}</td>
                <td className="num">{row.entries}</td>
                <td className="num">{formatHours(row.minutes)}</td>
              </tr>
            ))}
          </tbody>
          <tfoot>
            <tr>
              <td colSpan={2}>Total</td>
              <td className="num">{formatHours(total)}</td>
            </tr>
          </tfoot>
        </table>
      )}
    </div>
  );
}
