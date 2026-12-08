"use client";

import { useState } from "react";
import { Button } from "@/components/ui/Button";

type Member = { id: string; name: string | null };

type BulkActionsBarProps = {
  selectedIds: string[];
  members: Member[];
  onDone: () => void;
};

export function BulkActionsBar({ selectedIds, members, onDone }: BulkActionsBarProps) {
  const [assigneeId, setAssigneeId] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function send(path: string, body: unknown) {
    setBusy(true);
    setError(null);
    const res = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    setBusy(false);
    if (!res.ok) {
      const data = await res.json().catch(() => ({}));
      setError(data.error ?? "The update failed");
      return;
    }
    onDone();
  }

  if (selectedIds.length === 0) return null;

  return (
    <div className="bulk-bar">
      <span>{selectedIds.length} selected</span>
      <select value={assigneeId} onChange={(e) => setAssigneeId(e.target.value)} aria-label="Assignee">
        <option value="">Unassigned</option>
        {members.map((member) => (
          <option key={member.id} value={member.id}>
            {member.name ?? "Unnamed member"}
          </option>
        ))}
      </select>
      <Button
        variant="secondary"
        disabled={busy}
        onClick={() => send("/api/tasks/bulk-assign", { taskIds: selectedIds, assigneeId: assigneeId || null })}
      >
        Assign
      </Button>
      <Button variant="danger" disabled={busy} onClick={() => send("/api/tasks/bulk-archive", { taskIds: selectedIds })}>
        Archive
      </Button>
      {error && <span className="error">{error}</span>}
    </div>
  );
}
