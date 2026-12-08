import { withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { HttpError, json, parseBody } from "@/lib/http";
import { getPlan } from "@/lib/plans";
import { prisma } from "@/lib/prisma";
import { getStripe } from "@/lib/stripe";
import { appUrl } from "@/lib/urls";
import { checkoutSchema } from "@/lib/validation/billing";

export const POST = withRole("ADMIN", async (req, _ctx, user) => {
  const { plan } = await parseBody(req, checkoutSchema);

  const priceId = getPlan(plan).stripePriceId;
  if (!priceId) {
    throw new HttpError(400, "This plan cannot be purchased");
  }

  const org = await prisma.org.findUnique({
    where: { id: user.orgId },
    select: { id: true, stripeCustomerId: true },
  });
  if (!org) throw new HttpError(404, "Workspace not found");

  const seats = await prisma.membership.count({ where: { orgId: org.id } });

  const session = await getStripe().checkout.sessions.create({
    mode: "subscription",
    line_items: [{ price: priceId, quantity: Math.max(1, seats) }],
    client_reference_id: user.orgId,
    ...(org.stripeCustomerId ? { customer: org.stripeCustomerId } : { customer_email: user.email }),
    success_url: appUrl(`/api/billing/success?session_id={CHECKOUT_SESSION_ID}&plan=${plan}`),
    cancel_url: appUrl("/billing"),
  });

  await recordAudit(user, "billing.checkout_started", org.id, { plan, seats });

  return json({ url: session.url });
});
