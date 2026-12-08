import { withStaff } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { planOverrideSchema } from "@/lib/validation/billing";

export const GET = withStaff(async (_req, ctx) => {
  const org = await prisma.org.findUnique({
    where: { id: ctx.params.id },
    select: {
      id: true,
      name: true,
      slug: true,
      plan: true,
      stripeCustomerId: true,
      createdAt: true,
      memberships: {
        select: {
          role: true,
          createdAt: true,
          user: { select: { id: true, email: true, name: true } },
        },
        orderBy: { createdAt: "asc" },
      },
      _count: { select: { projects: true, clients: true, invoices: true } },
    },
  });
  if (!org) throw new HttpError(404, "Workspace not found");

  return json({ org });
});

export const PATCH = withStaff(async (req, ctx, user) => {
  const { plan, reason } = await parseBody(req, planOverrideSchema);

  const existing = await prisma.org.findUnique({
    where: { id: ctx.params.id },
    select: { id: true, plan: true },
  });
  if (!existing) throw new HttpError(404, "Workspace not found");

  const org = await prisma.org.update({
    where: { id: existing.id },
    data: { plan },
    select: { id: true, name: true, plan: true },
  });

  await recordAudit({ id: user.id, orgId: existing.id }, "staff.plan_override", existing.id, {
    from: existing.plan,
    to: plan,
    reason,
  });

  return json({ org });
});
