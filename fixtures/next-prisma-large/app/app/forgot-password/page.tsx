"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";

export default function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [message, setMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    const res = await fetch("/api/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email }),
    });
    const body = await res.json().catch(() => ({}));
    setPending(false);
    setMessage(body.message ?? body.error ?? "Please try again in a moment.");
  }

  return (
    <Card title="Reset your password">
      {message ? (
        <p>{message}</p>
      ) : (
        <form className="form" onSubmit={onSubmit}>
          <label>
            Email
            <input type="email" autoComplete="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
          </label>
          <Button type="submit" disabled={pending}>
            Send reset link
          </Button>
        </form>
      )}
      <p>
        <Link href="/login">Back to sign in</Link>
      </p>
    </Card>
  );
}
