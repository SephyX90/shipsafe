import { withAuth } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { HttpError, json } from "@/lib/http";
import { prisma } from "@/lib/prisma";

export const DELETE = withAuth(async (_req, ctx, user) => {
  const token = await prisma.apiToken.findFirst({
    where: { id: ctx.params.id, userId: user.id, revokedAt: null },
    select: { id: true, orgId: true, name: true },
  });
  if (!token) throw new HttpError(404, "Not found");

  await prisma.apiToken.update({
    where: { id: token.id },
    data: { revokedAt: new Date() },
  });

  if (token.orgId === user.orgId) {
    await recordAudit(user, "api_token.revoked", token.id, { name: token.name });
  }

  return json({ ok: true });
});
