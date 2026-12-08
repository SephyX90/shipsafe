import { z } from "zod";
import { withStaff } from "@/lib/auth/guards";
import { json, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { paginationSchema, toSkipTake } from "@/lib/validation/common";

const querySchema = paginationSchema.extend({
  q: z.string().trim().max(254).optional(),
});

export const GET = withStaff(async (req) => {
  const { q, ...page } = parseQuery(req, querySchema);

  const users = await prisma.user.findMany({
    where: q
      ? {
          OR: [
            { email: { contains: q, mode: "insensitive" as const } },
            { name: { contains: q, mode: "insensitive" as const } },
          ],
        }
      : {},
    select: {
      id: true,
      email: true,
      name: true,
      isStaff: true,
      emailVerifiedAt: true,
      createdAt: true,
      memberships: {
        select: { role: true, org: { select: { id: true, name: true, slug: true } } },
      },
    },
    orderBy: { createdAt: "desc" },
    ...toSkipTake(page),
  });

  return json({ users });
});
