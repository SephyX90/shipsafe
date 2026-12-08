"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";

export function WebhookForm({ events }: { events: readonly string[] }) {
  const router = useRouter();
  const [url, setUrl] = useState("");
  const [selected, setSelected] = useState<string[]>([...events]);
  const [secret, setSecret] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  function toggle(event: string) {
    setSelected((current) => (current.includes(event) ? current.filter((e) => e !== event) : [...current, event]));
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const res = await fetch("/api/webhooks", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, events: selected }),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) {
      setError(body.error ?? "Could not add the webhook");
      return;
    }
    setSecret(body.webhook.secret);
    setUrl("");
    router.refresh();
  }

  return (
    <form onSubmit={submit}>
      <label>
        Endpoint URL
        <input type="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://" required />
      </label>
      <fieldset>
        <legend>Events</legend>
        {events.map((event) => (
          <label key={event} className="checkbox">
            <input type="checkbox" checked={selected.includes(event)} onChange={() => toggle(event)} />
            {event}
          </label>
        ))}
      </fieldset>
      <Button type="submit" disabled={selected.length === 0}>
        Add webhook
      </Button>
      {error && <p className="error">{error}</p>}
      {secret && (
        <p className="notice">
          Signing secret (shown once): <code>{secret}</code>
        </p>
      )}
    </form>
  );
}
