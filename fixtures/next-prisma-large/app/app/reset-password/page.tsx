"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";

type ResetPasswordPageProps = {
  searchParams: { token?: string };
};

export default function ResetPasswordPage({ searchParams }: ResetPasswordPageProps) {
  const token = searchParams.token ?? "";
  const [password, setPassword] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    if (password !== confirmation) {
      setError("The two passwords do not match.");
      return;
    }

    const res = await fetch("/api/auth/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token, password }),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      setError(body.error ?? "Could not reset your password.");
      return;
    }
    setDone(true);
  }

  if (!token) {
    return (
      <Card title="Reset your password">
        <p>
          This link is missing its reset code. <Link href="/forgot-password">Request a new link</Link>.
        </p>
      </Card>
    );
  }

  return (
    <Card title="Choose a new password">
      {done ? (
        <p>
          Your password has been changed. <Link href="/login">Sign in</Link>
        </p>
      ) : (
        <form className="form" onSubmit={onSubmit}>
          <label>
            New password
            <input
              type="password"
              autoComplete="new-password"
              minLength={10}
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
          <label>
            Confirm new password
            <input
              type="password"
              autoComplete="new-password"
              required
              value={confirmation}
              onChange={(e) => setConfirmation(e.target.value)}
            />
          </label>
          {error && <p className="form-error">{error}</p>}
          <Button type="submit">Change password</Button>
        </form>
      )}
    </Card>
  );
}
