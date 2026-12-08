import { NextResponse } from "next/server";
import { withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { HttpError, parseQuery } from "@/lib/http";
import { isPlanId } from "@/lib/plans";
import { prisma } from "@/lib/prisma";
import { getStripe } from "@/lib/stripe";
import { appUrl } from "@/lib/urls";
import { checkoutSuccessQuerySchema } from "@/lib/validation/billing";

export const GET = withRole("ADMIN", async (req, _ctx, user) => {
  const query = parseQuery(req, checkoutSuccessQuerySchema);

  const session = await getStripe().checkout.sessions.retrieve(query.session_id);
  if (session.payment_status !== "paid") {
    throw new HttpError(402, "Payment has not completed");
  }
  if (session.client_reference_id !== user.orgId) {
    throw new HttpError(404, "Checkout session not found");
  }

  const customerId = typeof session.customer === "string" ? session.customer : session.customer?.id;

  const plan = isPlanId(query.plan) ? query.plan : "team";
  await prisma.org.update({
    where: { id: user.orgId },
    data: { plan, ...(customerId ? { stripeCustomerId: customerId } : {}) },
  });

  await recordAudit(user, "billing.plan_changed", user.orgId, { plan, sessionId: session.id });

  return NextResponse.redirect(appUrl("/billing"));
});
