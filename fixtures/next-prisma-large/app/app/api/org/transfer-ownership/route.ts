import { withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { transferOwnershipSchema } from "@/lib/validation/org";

export const POST = withRole("OWNER", async (req, _ctx, user) => {
  const { userId } = await parseBody(req, transferOwnershipSchema);

  if (userId === user.id) {
    throw new HttpError(400, "You already own this workspace");
  }

  const result = await prisma.$transaction(async (tx) => {
    const current = await tx.membership.findUnique({
      where: { userId_orgId: { userId: user.id, orgId: user.orgId } },
      select: { id: true, role: true },
    });
    if (!current || current.role !== "OWNER") {
      throw new HttpError(403, "Only an owner can transfer ownership");
    }

    const target = await tx.membership.findFirst({
      where: tenantWhere(user, { userId }),
      select: { id: true, role: true },
    });
    if (!target) {
      throw new HttpError(404, "That person is not a member of this workspace");
    }

    const newOwner = await tx.membership.update({
      where: { id: target.id },
      data: { role: "OWNER" },
      select: { id: true, role: true, user: { select: { id: true, name: true, email: true } } },
    });
    await tx.membership.update({
      where: { id: current.id },
      data: { role: "ADMIN" },
    });

    return { newOwner, previousRole: target.role };
  });

  await recordAudit(user, "org.ownership_transferred", userId, { previousRole: result.previousRole });
  return json({ owner: result.newOwner });
});
