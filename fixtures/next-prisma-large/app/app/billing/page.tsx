import { redirect } from "next/navigation";
import { PlanPicker } from "@/components/billing/PlanPicker";
import { Card } from "@/components/ui/Card";
import { roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { getPlan, PLANS } from "@/lib/plans";
import { prisma } from "@/lib/prisma";

export default async function BillingPage() {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/billing");

  const org = await prisma.org.findUnique({
    where: { id: user.orgId },
    select: { name: true, plan: true, stripeCustomerId: true, _count: { select: { memberships: true } } },
  });
  if (!org) redirect("/dashboard");

  const current = getPlan(org.plan);
  const canManage = roleAtLeast(user.role, "ADMIN");

  return (
    <>
      <h1>Billing</h1>
      <Card title="Current plan">
        <p>
          <strong>{current.name}</strong> for {org.name}, {org._count.memberships}{" "}
          {org._count.memberships === 1 ? "member" : "members"}
          {current.seatLimit ? ` of ${current.seatLimit}` : ""}.
        </p>
      </Card>

      {canManage ? (
        <Card title="Change plan">
          <PlanPicker
            currentPlan={current.id}
            hasBillingAccount={Boolean(org.stripeCustomerId)}
            plans={Object.values(PLANS).map((plan) => ({
              id: plan.id,
              name: plan.name,
              monthlyPriceCents: plan.monthlyPriceCents,
              purchasable: Boolean(plan.stripePriceId),
            }))}
          />
        </Card>
      ) : (
        <p className="muted">Ask a workspace admin to change the plan.</p>
      )}
    </>
  );
}
