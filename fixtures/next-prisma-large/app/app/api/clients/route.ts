import { withAuth } from "@/lib/auth/guards";
import { tenantWhere } from "@/lib/db/scope";
import { json, parseBody, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { toSkipTake } from "@/lib/validation/common";
import { createClientSchema, listClientsQuerySchema } from "@/lib/validation/clients";

const clientSelect = {
  id: true,
  name: true,
  email: true,
  createdAt: true,
  _count: { select: { projects: true, invoices: true } },
} as const;

export const GET = withAuth(async (req, _ctx, user) => {
  const { q, ...page } = parseQuery(req, listClientsQuerySchema);

  const clients = await prisma.client.findMany({
    where: tenantWhere(user, q ? { name: { contains: q, mode: "insensitive" as const } } : {}),
    select: clientSelect,
    orderBy: { name: "asc" },
    ...toSkipTake(page),
  });

  return json({ clients });
});

export const POST = withAuth(async (req, _ctx, user) => {
  const body = await parseBody(req, createClientSchema);

  const client = await prisma.client.create({
    data: { orgId: user.orgId, name: body.name, email: body.email ?? null },
    select: clientSelect,
  });

  return json({ client }, { status: 201 });
});
