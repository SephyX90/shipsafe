"use client";

import { useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";

export function NewTicketForm() {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const data = Object.fromEntries(new FormData(form));

    const res = await fetch("/api/tickets", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(data),
    });

    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      setError(body.error ?? "Could not create ticket");
      return;
    }

    form.reset();
    setError(null);
    router.refresh();
  }

  return (
    <form onSubmit={onSubmit} style={{ display: "grid", gap: 8, margin: "24px 0" }}>
      <input name="subject" placeholder="Subject" required />
      <input name="requesterEmail" type="email" placeholder="Requester email" required />
      <textarea name="body" placeholder="Describe the issue" rows={3} />
      <select name="priority" defaultValue="NORMAL">
        <option value="LOW">Low</option>
        <option value="NORMAL">Normal</option>
        <option value="HIGH">High</option>
        <option value="URGENT">Urgent</option>
      </select>
      {error && <p role="alert">{error}</p>}
      <button type="submit">Create ticket</button>
    </form>
  );
}
