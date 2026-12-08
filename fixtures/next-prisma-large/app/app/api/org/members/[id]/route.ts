import { withRole } from "@/lib/auth/guards";
import { roleAtLeast } from "@/lib/auth/roles";
import { recordAudit } from "@/lib/audit";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { updateMemberRoleSchema } from "@/lib/validation/org";

const memberSelect = {
  id: true,
  role: true,
  createdAt: true,
  user: { select: { id: true, name: true, email: true } },
} as const;

export const PATCH = withRole("ADMIN", async (req, ctx, user) => {
  const { role } = await parseBody(req, updateMemberRoleSchema);

  const membership = await prisma.membership.findFirst({
    where: tenantWhere(user, { id: ctx.params.id }),
    select: { id: true, role: true, userId: true },
  });
  if (!membership) throw new HttpError(404, "Not found");

  const updated = await prisma.membership.update({
    where: { id: membership.id },
    data: { role },
    select: memberSelect,
  });

  await recordAudit(user, "member.role_changed", membership.userId, { from: membership.role, to: role });
  return json({ member: updated });
});

export const DELETE = withRole("ADMIN", async (_req, ctx, user) => {
  const membership = await prisma.membership.findFirst({
    where: tenantWhere(user, { id: ctx.params.id }),
    select: { id: true, role: true, userId: true },
  });
  if (!membership) throw new HttpError(404, "Not found");

  if (membership.role === "OWNER") {
    if (!roleAtLeast(user.role, "OWNER")) {
      throw new HttpError(403, "Only owners can remove another owner");
    }
    const owners = await prisma.membership.count({
      where: tenantWhere(user, { role: "OWNER" as const }),
    });
    if (owners <= 1) {
      throw new HttpError(400, "A workspace must keep at least one owner");
    }
  }

  await prisma.membership.delete({ where: { id: membership.id } });

  await recordAudit(user, "member.removed", membership.userId, { role: membership.role });
  return json({ ok: true });
});
