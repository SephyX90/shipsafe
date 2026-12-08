"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";

type TimeEntryFormProps = {
  projects: { id: string; name: string }[];
  defaultDate: string;
};

function parseDuration(value: string): number | null {
  const trimmed = value.trim();
  const hm = trimmed.match(/^(\d{1,2}):(\d{2})$/);
  if (hm) return Number(hm[1]) * 60 + Number(hm[2]);
  const hours = Number(trimmed.replace(",", "."));
  return Number.isFinite(hours) && hours > 0 ? Math.round(hours * 60) : null;
}

export function TimeEntryForm({ projects, defaultDate }: TimeEntryFormProps) {
  const router = useRouter();
  const [projectId, setProjectId] = useState(projects[0]?.id ?? "");
  const [date, setDate] = useState(defaultDate);
  const [duration, setDuration] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    const minutes = parseDuration(duration);
    if (!minutes) {
      setError("Enter a duration like 1.5 or 1:30");
      return;
    }

    setSaving(true);
    setError(null);
    const res = await fetch("/api/time-entries", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ projectId, date, minutes, note: note || undefined }),
    });
    setSaving(false);

    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      setError(body.error ?? "Could not save the entry");
      return;
    }
    setDuration("");
    setNote("");
    router.refresh();
  }

  return (
    <form className="form-inline" onSubmit={submit}>
      <select value={projectId} onChange={(e) => setProjectId(e.target.value)} aria-label="Project" required>
        {projects.map((p) => (
          <option key={p.id} value={p.id}>
            {p.name}
          </option>
        ))}
      </select>
      <input type="date" value={date} onChange={(e) => setDate(e.target.value)} required />
      <input placeholder="1:30" value={duration} onChange={(e) => setDuration(e.target.value)} required />
      <input placeholder="What did you work on?" value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} />
      <Button type="submit" disabled={saving || !projectId}>
        Log time
      </Button>
      {error && <p className="error">{error}</p>}
    </form>
  );
}
