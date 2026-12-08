import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { getCurrentUser, isOrgAdmin } from "@/lib/session";
import { stripe } from "@/lib/stripe";
import { getPlan } from "@/lib/plans";
import { appUrl } from "@/lib/mail";

export async function POST(req: Request) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  if (!isOrgAdmin(user)) return NextResponse.json({ error: "Forbidden" }, { status: 403 });

  const { planId, seats, unitAmount } = await req.json().catch(() => ({}));

  const plan = getPlan(String(planId));
  const quantity = Number.parseInt(String(seats), 10);
  if (!plan || !Number.isInteger(quantity) || quantity < 1 || quantity > 500) {
    return NextResponse.json({ error: "Choose a plan and between 1 and 500 seats" }, { status: 400 });
  }

  const org = await prisma.organization.findUniqueOrThrow({ where: { id: user.orgId } });

  const session = await stripe.checkout.sessions.create({
    mode: "subscription",
    customer: org.stripeCustomerId ?? undefined,
    customer_email: org.stripeCustomerId ? undefined : user.email,
    line_items: [
      {
        quantity,
        price_data: {
          currency: "usd",
          unit_amount: Number(unitAmount),
          recurring: { interval: "month" },
          product_data: { name: `Deskline ${plan.name}` },
        },
      },
    ],
    metadata: { orgId: org.id, planId: plan.id, seats: String(quantity) },
    success_url: appUrl("/dashboard/billing?status=success"),
    cancel_url: appUrl("/dashboard/billing"),
  });

  return NextResponse.json({ url: session.url });
}
