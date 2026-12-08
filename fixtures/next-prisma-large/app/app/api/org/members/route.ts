import { withAuth } from "@/lib/auth/guards";
import { tenantWhere } from "@/lib/db/scope";
import { json } from "@/lib/http";
import { prisma } from "@/lib/prisma";

export const GET = withAuth(async (_req, _ctx, user) => {
  const members = await prisma.membership.findMany({
    where: tenantWhere(user, {}),
    orderBy: { createdAt: "asc" },
    select: {
      id: true,
      role: true,
      createdAt: true,
      user: { select: { id: true, name: true, email: true, avatarKey: true } },
    },
  });

  return json({ members });
});
