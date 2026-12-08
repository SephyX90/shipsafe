import { z } from "zod";
import { withStaff } from "@/lib/auth/guards";
import { json, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { paginationSchema, toSkipTake } from "@/lib/validation/common";

const querySchema = paginationSchema.extend({
  q: z.string().trim().max(100).optional(),
  plan: z.enum(["free", "team", "business"]).optional(),
});

export const GET = withStaff(async (req) => {
  const { q, plan, ...page } = parseQuery(req, querySchema);

  const orgs = await prisma.org.findMany({
    where: {
      ...(plan ? { plan } : {}),
      ...(q
        ? {
            OR: [
              { name: { contains: q, mode: "insensitive" as const } },
              { slug: { contains: q, mode: "insensitive" as const } },
            ],
          }
        : {}),
    },
    select: {
      id: true,
      name: true,
      slug: true,
      plan: true,
      createdAt: true,
      _count: { select: { memberships: true, projects: true } },
    },
    orderBy: { createdAt: "desc" },
    ...toSkipTake(page),
  });

  return json({ orgs });
});
