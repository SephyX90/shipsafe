"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";

export function ClientForm() {
  const router = useRouter();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(event: FormEvent) {
    event.preventDefault();
    setSaving(true);
    setError(null);

    const res = await fetch("/api/clients", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name, email: email.trim() ? email : null }),
    });

    setSaving(false);
    if (!res.ok) {
      const data = (await res.json().catch(() => ({}))) as { error?: string };
      setError(data.error ?? "Could not save the client");
      return;
    }

    setName("");
    setEmail("");
    router.refresh();
  }

  return (
    <form onSubmit={onSubmit} className="form-row">
      <input placeholder="Client name" value={name} onChange={(e) => setName(e.target.value)} required maxLength={120} />
      <input type="email" placeholder="Billing email (optional)" value={email} onChange={(e) => setEmail(e.target.value)} />
      <Button type="submit" disabled={saving}>
        {saving ? "Saving..." : "Add client"}
      </Button>
      {error && <p className="error">{error}</p>}
    </form>
  );
}
