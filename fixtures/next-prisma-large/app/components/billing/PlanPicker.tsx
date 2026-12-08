"use client";

import { useState } from "react";
import { Button } from "@/components/ui/Button";

type PlanOption = {
  id: string;
  name: string;
  monthlyPriceCents: number;
  purchasable: boolean;
};

type PlanPickerProps = {
  plans: PlanOption[];
  currentPlan: string;
  hasBillingAccount: boolean;
};

async function postForUrl(path: string, body?: unknown): Promise<string> {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = (await res.json()) as { url?: string; error?: string };
  if (!res.ok || !data.url) throw new Error(data.error ?? "Could not reach billing");
  return data.url;
}

export function PlanPicker({ plans, currentPlan, hasBillingAccount }: PlanPickerProps) {
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function go(key: string, path: string, body?: unknown) {
    setBusy(key);
    setError(null);
    try {
      window.location.assign(await postForUrl(path, body));
    } catch (err) {
      setError((err as Error).message);
      setBusy(null);
    }
  }

  return (
    <div>
      <div className="grid">
        {plans.map((plan) => (
          <div key={plan.id} className="card">
            <h3>{plan.name}</h3>
            <p className="price">
              {plan.monthlyPriceCents === 0 ? "Free" : `$${(plan.monthlyPriceCents / 100).toFixed(0)}/seat/mo`}
            </p>
            {plan.id === currentPlan ? (
              <span className="muted">Current plan</span>
            ) : plan.purchasable ? (
              <Button disabled={busy !== null} onClick={() => go(plan.id, "/api/billing/checkout", { plan: plan.id })}>
                {busy === plan.id ? "Redirecting..." : `Switch to ${plan.name}`}
              </Button>
            ) : null}
          </div>
        ))}
      </div>
      {hasBillingAccount && (
        <p>
          <Button variant="secondary" disabled={busy !== null} onClick={() => go("portal", "/api/billing/portal")}>
            Manage payment details
          </Button>
        </p>
      )}
      {error && <p className="error">{error}</p>}
    </div>
  );
}
