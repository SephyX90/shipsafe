"use client";

import { useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";

type Summary = {
  activeProjects: number;
  openTasks: number;
  overdueTasks: number;
  completedThisWeek: number;
  minutesThisWeek: number;
};

function formatHours(minutes: number): string {
  const hours = minutes / 60;
  return `${hours.toFixed(hours < 10 ? 1 : 0)}h`;
}

export function SummaryCards() {
  const [summary, setSummary] = useState<Summary | null>(null);

  useEffect(() => {
    fetch("/api/dashboard/summary")
      .then((res) => (res.ok ? res.json() : null))
      .then(setSummary);
  }, []);

  const tiles = summary
    ? [
        { label: "Active projects", value: String(summary.activeProjects) },
        { label: "Open tasks", value: String(summary.openTasks) },
        { label: "Overdue", value: String(summary.overdueTasks) },
        { label: "Done this week", value: String(summary.completedThisWeek) },
        { label: "Logged this week", value: formatHours(summary.minutesThisWeek) },
      ]
    : [];

  return (
    <div className="grid stats">
      {summary === null ? (
        <p className="muted">Loading…</p>
      ) : (
        tiles.map((tile) => (
          <Card key={tile.label}>
            <p className="stat-value">{tile.value}</p>
            <p className="muted">{tile.label}</p>
          </Card>
        ))
      )}
    </div>
  );
}
