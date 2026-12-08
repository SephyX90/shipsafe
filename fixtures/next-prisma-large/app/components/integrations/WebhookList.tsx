"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/ui/Button";

export type WebhookItem = {
  id: string;
  url: string;
  events: string[];
  active: boolean;
  createdAt: string;
};

type TestResult = { status: number; body: string };

export function WebhookList({ webhooks }: { webhooks: WebhookItem[] }) {
  const router = useRouter();
  const [results, setResults] = useState<Record<string, TestResult>>({});

  async function send(id: string, method: "PATCH" | "DELETE", body?: unknown) {
    await fetch(`/api/webhooks/${encodeURIComponent(id)}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    router.refresh();
  }

  async function test(id: string) {
    const res = await fetch(`/api/webhooks/${encodeURIComponent(id)}/test`, { method: "POST" });
    const body = await res.json().catch(() => ({ status: res.status, body: "" }));
    setResults((current) => ({ ...current, [id]: { status: body.status ?? res.status, body: body.body ?? body.error ?? "" } }));
  }

  if (webhooks.length === 0) {
    return <p className="muted">No webhooks yet.</p>;
  }

  return (
    <ul className="list">
      {webhooks.map((hook) => (
        <li key={hook.id}>
          <div>
            <strong>{hook.url}</strong> {hook.active ? "" : "(paused)"}
            <div className="muted">{hook.events.join(", ")}</div>
          </div>
          <div className="actions">
            <Button variant="secondary" onClick={() => test(hook.id)}>
              Send test
            </Button>
            <Button variant="ghost" onClick={() => send(hook.id, "PATCH", { active: !hook.active })}>
              {hook.active ? "Pause" : "Resume"}
            </Button>
            <Button
              variant="danger"
              onClick={() => confirm("Delete this webhook?") && send(hook.id, "DELETE")}
            >
              Delete
            </Button>
          </div>
          {results[hook.id] && (
            <pre className="response">
              HTTP {results[hook.id].status}
              {"\n"}
              {results[hook.id].body}
            </pre>
          )}
        </li>
      ))}
    </ul>
  );
}
