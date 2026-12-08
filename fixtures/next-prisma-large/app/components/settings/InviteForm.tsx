"use client";

import type { Role } from "@prisma/client";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";

type InviteFormProps = {
  viewerRole: Role;
};

export function InviteForm({ viewerRole }: InviteFormProps) {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("MEMBER");
  const [status, setStatus] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setStatus(null);

    const res = await fetch("/api/org/invites", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, role }),
    });
    const body = await res.json().catch(() => ({}));
    setPending(false);

    if (!res.ok) {
      setStatus(body.error ?? "Could not send the invitation");
      return;
    }
    setStatus(`Invitation sent to ${email}.`);
    setEmail("");
    router.refresh();
  }

  return (
    <form className="form form-inline" onSubmit={onSubmit}>
      <input
        type="email"
        placeholder="name@agency.com"
        required
        value={email}
        onChange={(e) => setEmail(e.target.value)}
      />
      <select value={role} onChange={(e) => setRole(e.target.value as Role)}>
        <option value="MEMBER">Member</option>
        <option value="ADMIN">Admin</option>
        {viewerRole === "OWNER" && <option value="OWNER">Owner</option>}
      </select>
      <Button type="submit" disabled={pending}>
        Send invite
      </Button>
      {status && <p className="form-status">{status}</p>}
    </form>
  );
}
