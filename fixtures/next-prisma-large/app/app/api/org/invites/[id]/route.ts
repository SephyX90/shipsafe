import { withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json } from "@/lib/http";
import { prisma } from "@/lib/prisma";

export const DELETE = withRole("ADMIN", async (_req, ctx, user) => {
  const invite = await prisma.invite.findFirst({
    where: tenantWhere(user, { id: ctx.params.id, acceptedAt: null }),
    select: { id: true, email: true },
  });
  if (!invite) throw new HttpError(404, "Not found");

  await prisma.invite.delete({ where: { id: invite.id } });

  await recordAudit(user, "invite.revoked", invite.id, { email: invite.email });
  return json({ ok: true });
});
