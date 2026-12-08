import { withRole } from "@/lib/auth/guards";
import { tenantWhere } from "@/lib/db/scope";
import { json, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { paginationSchema, toSkipTake } from "@/lib/validation/common";

export const GET = withRole("ADMIN", async (req, _ctx, user) => {
  const pagination = parseQuery(req, paginationSchema);
  const where = tenantWhere(user, {});

  const [entries, total] = await Promise.all([
    prisma.auditLog.findMany({
      where,
      orderBy: { createdAt: "desc" },
      ...toSkipTake(pagination),
      select: {
        id: true,
        action: true,
        target: true,
        meta: true,
        createdAt: true,
        actor: { select: { id: true, name: true, email: true } },
      },
    }),
    prisma.auditLog.count({ where }),
  ]);

  return json({ entries, total, page: pagination.page, perPage: pagination.perPage });
});
