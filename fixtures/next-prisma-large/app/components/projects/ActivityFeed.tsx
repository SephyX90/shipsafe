"use client";

import { useEffect, useState } from "react";
import { Card } from "@/components/ui/Card";

type ActivityEvent = {
  id: string;
  kind: string;
  createdAt: string;
  data: Record<string, unknown> | null;
  actor: { id: string; name: string | null };
};

const KIND_LABELS: Record<string, string> = {
  "project.created": "created the project",
  "project.updated": "updated the project",
  "project.archived": "archived the project",
  "task.created": "added a task",
  "task.updated": "updated a task",
  "task.completed": "completed a task",
  "comment.created": "commented on a task",
  "attachment.added": "attached a file",
  "time.logged": "logged time",
};

function describe(event: ActivityEvent): string {
  const label = KIND_LABELS[event.kind] ?? event.kind;
  const title = typeof event.data?.title === "string" ? ` “${event.data.title}”` : "";
  return `${label}${title}`;
}

function timeAgo(value: string): string {
  const minutes = Math.round((Date.now() - new Date(value).getTime()) / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

export function ActivityFeed({ projectId }: { projectId: string }) {
  const [events, setEvents] = useState<ActivityEvent[] | null>(null);

  useEffect(() => {
    let cancelled = false;
    fetch(`/api/projects/${projectId}/activity`)
      .then((res) => (res.ok ? res.json() : { events: [] }))
      .then((body) => {
        if (!cancelled) setEvents(body.events);
      });
    return () => {
      cancelled = true;
    };
  }, [projectId]);

  return (
    <Card title="Activity">
      {events === null ? (
        <p className="muted">Loading…</p>
      ) : events.length === 0 ? (
        <p className="muted">Nothing has happened here yet.</p>
      ) : (
        <ol className="activity">
          {events.map((event) => (
            <li key={event.id}>
              <strong>{event.actor.name ?? "Someone"}</strong> {describe(event)}{" "}
              <span className="muted">{timeAgo(event.createdAt)}</span>
            </li>
          ))}
        </ol>
      )}
    </Card>
  );
}
