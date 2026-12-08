import { withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { HttpError, json } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { getStripe } from "@/lib/stripe";
import { appUrl } from "@/lib/urls";

export const POST = withRole("ADMIN", async (_req, _ctx, user) => {
  const org = await prisma.org.findUnique({
    where: { id: user.orgId },
    select: { id: true, stripeCustomerId: true },
  });
  if (!org) throw new HttpError(404, "Workspace not found");
  if (!org.stripeCustomerId) {
    throw new HttpError(400, "This workspace has no billing account yet");
  }

  const portal = await getStripe().billingPortal.sessions.create({
    customer: org.stripeCustomerId,
    return_url: appUrl("/billing"),
  });

  await recordAudit(user, "billing.portal_opened", org.id);

  return json({ url: portal.url });
});
