"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";
import { STATUS_OPTIONS } from "./TaskStatusBadge";

type Member = { id: string; name: string | null };

type ExistingTask = {
  id: string;
  title: string;
  description: string | null;
  status: string;
  assigneeId: string | null;
  dueDate: string | null;
};

type TaskFormProps = {
  projectId: string;
  members: Member[];
  task?: ExistingTask;
};

export function TaskForm({ projectId, members, task }: TaskFormProps) {
  const router = useRouter();
  const [title, setTitle] = useState(task?.title ?? "");
  const [description, setDescription] = useState(task?.description ?? "");
  const [status, setStatus] = useState(task?.status ?? "OPEN");
  const [assigneeId, setAssigneeId] = useState(task?.assigneeId ?? "");
  const [dueDate, setDueDate] = useState(task?.dueDate?.slice(0, 10) ?? "");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError(null);

    const url = task ? `/api/projects/${projectId}/tasks/${task.id}` : `/api/projects/${projectId}/tasks`;
    const res = await fetch(url, {
      method: task ? "PATCH" : "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title,
        description: description || null,
        status,
        assigneeId: assigneeId || null,
        dueDate: dueDate || null,
      }),
    });
    setSaving(false);

    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      setError(body.error ?? "Could not save the task");
      return;
    }

    if (!task) {
      setTitle("");
      setDescription("");
      setAssigneeId("");
      setDueDate("");
    }
    router.refresh();
  }

  return (
    <form onSubmit={onSubmit} className="form">
      <label>
        Title
        <input value={title} onChange={(e) => setTitle(e.target.value)} maxLength={200} required />
      </label>
      <label>
        Description
        <textarea value={description} onChange={(e) => setDescription(e.target.value)} rows={4} />
      </label>
      <div className="form-row">
        <label>
          Status
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            {STATUS_OPTIONS.map((option) => (
              <option key={option.value} value={option.value}>
                {option.label}
              </option>
            ))}
          </select>
        </label>
        <label>
          Assignee
          <select value={assigneeId} onChange={(e) => setAssigneeId(e.target.value)}>
            <option value="">Unassigned</option>
            {members.map((member) => (
              <option key={member.id} value={member.id}>
                {member.name ?? "Unnamed member"}
              </option>
            ))}
          </select>
        </label>
        <label>
          Due
          <input type="date" value={dueDate} onChange={(e) => setDueDate(e.target.value)} />
        </label>
      </div>
      {error && <p className="error">{error}</p>}
      <Button type="submit" disabled={saving}>
        {saving ? "Saving…" : task ? "Save changes" : "Add task"}
      </Button>
    </form>
  );
}
