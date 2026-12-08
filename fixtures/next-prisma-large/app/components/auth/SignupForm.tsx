"use client";

import { signIn } from "next-auth/react";
import { useState, type ChangeEvent, type FormEvent } from "react";
import { Button } from "@/components/ui/Button";

export function SignupForm() {
  const [form, setForm] = useState({ name: "", email: "", password: "", workspaceName: "" });
  const [error, setError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  function update(field: keyof typeof form) {
    return (event: ChangeEvent<HTMLInputElement>) => setForm({ ...form, [field]: event.target.value });
  }

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setError(null);

    const res = await fetch("/api/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(form),
    });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      setError(body.error ?? "We could not create your account.");
      setPending(false);
      return;
    }

    await signIn("credentials", { email: form.email, password: form.password, redirect: false });
    window.location.assign("/dashboard");
  }

  return (
    <form className="form" onSubmit={onSubmit}>
      <label>
        Your name
        <input required maxLength={80} value={form.name} onChange={update("name")} />
      </label>
      <label>
        Work email
        <input type="email" autoComplete="email" required value={form.email} onChange={update("email")} />
      </label>
      <label>
        Password
        <input
          type="password"
          autoComplete="new-password"
          minLength={10}
          required
          value={form.password}
          onChange={update("password")}
        />
      </label>
      <label>
        Agency or team name
        <input required maxLength={80} value={form.workspaceName} onChange={update("workspaceName")} />
      </label>
      {error && <p className="form-error">{error}</p>}
      <Button type="submit" disabled={pending}>
        {pending ? "Creating your workspace..." : "Create account"}
      </Button>
    </form>
  );
}
