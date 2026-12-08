"use client";

import { useState } from "react";
import { createClient } from "@/lib/supabase/client";

export default function LoginPage() {
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    const { error } = await createClient().auth.signInWithOtp({
      email,
      options: { emailRedirectTo: `${window.location.origin}/auth/callback?next=/dashboard` },
    });
    if (error) setError(error.message);
    else setSent(true);
  }

  if (sent) {
    return <p>Check your inbox for a sign-in link.</p>;
  }

  return (
    <form onSubmit={onSubmit} className="card">
      <h1>Sign in to Inkwell</h1>
      <input
        type="email"
        required
        value={email}
        onChange={(e) => setEmail(e.target.value)}
        placeholder="you@company.com"
      />
      <button type="submit">Send magic link</button>
      {error && <p className="error">{error}</p>}
    </form>
  );
}
