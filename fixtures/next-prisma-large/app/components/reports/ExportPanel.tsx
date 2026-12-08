"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/Button";

type Job = { id: string; kind: string; status: string; createdAt: string };

export function ExportPanel() {
  const [jobs, setJobs] = useState<Job[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    const res = await fetch("/api/exports");
    if (res.ok) setJobs((await res.json()).jobs);
  }

  useEffect(() => {
    void load();
  }, []);

  async function create(kind: "time" | "tasks") {
    setBusy(true);
    setError(null);
    const res = await fetch("/api/exports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ kind }),
    });
    setBusy(false);
    if (!res.ok) {
      setError("The export could not be created");
      return;
    }
    await load();
  }

  return (
    <div>
      <div className="form-inline">
        <Button variant="secondary" disabled={busy} onClick={() => create("time")}>
          Export time (CSV)
        </Button>
        <Button variant="secondary" disabled={busy} onClick={() => create("tasks")}>
          Export tasks (CSV)
        </Button>
      </div>
      {error && <p className="error">{error}</p>}
      <ul className="list">
        {jobs.map((job) => (
          <li key={job.id}>
            {job.kind} · {new Date(job.createdAt).toLocaleString()} ·{" "}
            {job.status === "ready" ? (
              <a href={`/api/exports/${encodeURIComponent(job.id)}/download`}>Download</a>
            ) : (
              job.status
            )}
          </li>
        ))}
      </ul>
    </div>
  );
}
