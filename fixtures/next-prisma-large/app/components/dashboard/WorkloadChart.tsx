"use client";

import { useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";

type WorkloadRow = {
  assignee: { id: string; name: string | null } | null;
  openTasks: number;
  overdueTasks: number;
};

export function WorkloadChart() {
  const [rows, setRows] = useState<WorkloadRow[] | null>(null);

  useEffect(() => {
    fetch("/api/dashboard/workload")
      .then((res) => (res.ok ? res.json() : { rows: [] }))
      .then((body) => setRows(body.rows));
  }, []);

  const max = Math.max(1, ...(rows ?? []).map((row) => row.openTasks));

  return (
    <Card title="Open work by person">
      {rows === null ? (
        <p className="muted">Loading…</p>
      ) : rows.length === 0 ? (
        <p className="muted">No open tasks. Nice.</p>
      ) : (
        <ul className="workload">
          {rows.map((row) => (
            <li key={row.assignee?.id ?? "unassigned"}>
              <span className="workload-name">{row.assignee ? row.assignee.name ?? "Unnamed" : "Unassigned"}</span>
              <span className="workload-bar" style={{ width: `${(row.openTasks / max) * 100}%` }} />
              <span className="workload-count">
                {row.openTasks}
                {row.overdueTasks > 0 && <span className="overdue"> ({row.overdueTasks} overdue)</span>}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
