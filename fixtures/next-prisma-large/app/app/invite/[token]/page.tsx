"use client";

import Link from "next/link";
import { useState } from "react";
import { Button } from "@/components/ui/Button";
import { Card } from "@/components/ui/Card";

type InvitePageProps = {
  params: { token: string };
};

export default function InvitePage({ params }: InvitePageProps) {
  const [state, setState] = useState<"idle" | "pending" | "signin" | "error">("idle");
  const [error, setError] = useState<string | null>(null);
  const returnTo = `/invite/${encodeURIComponent(params.token)}`;

  async function accept() {
    setState("pending");
    const res = await fetch("/api/invites/accept", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: params.token }),
    });

    if (res.status === 401) {
      setState("signin");
      return;
    }
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      setError(body.error ?? "This invitation could not be accepted.");
      setState("error");
      return;
    }

    const { membership } = await res.json();
    await fetch("/api/session/switch-org", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ orgId: membership.orgId }),
    });
    window.location.assign("/dashboard");
  }

  return (
    <Card title="You have been invited to Cadence">
      {state === "signin" ? (
        <p>
          Sign in with the email address the invitation was sent to, then come back to this page.{" "}
          <Link href={`/login?next=${encodeURIComponent(returnTo)}`}>Sign in</Link> or{" "}
          <Link href="/signup">create an account</Link>.
        </p>
      ) : (
        <>
          <p>Accept the invitation to join your team&apos;s workspace.</p>
          {error && <p className="form-error">{error}</p>}
          <Button onClick={accept} disabled={state === "pending"}>
            Accept invitation
          </Button>
        </>
      )}
    </Card>
  );
}
