import { withAuth, withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { updateClientSchema } from "@/lib/validation/clients";

const clientSelect = {
  id: true,
  name: true,
  email: true,
  createdAt: true,
  projects: { select: { id: true, name: true, archivedAt: true }, orderBy: { name: "asc" as const } },
  invoices: {
    select: { id: true, number: true, status: true, dueAt: true },
    orderBy: { createdAt: "desc" as const },
    take: 20,
  },
} as const;

async function loadClient(orgId: string, id: string) {
  const client = await prisma.client.findFirst({
    where: tenantWhere({ orgId }, { id }),
    select: { id: true },
  });
  if (!client) throw new HttpError(404, "Client not found");
  return client;
}

export const GET = withAuth(async (_req, ctx, user) => {
  const client = await prisma.client.findFirst({
    where: tenantWhere(user, { id: ctx.params.id }),
    select: clientSelect,
  });
  if (!client) throw new HttpError(404, "Client not found");
  return json({ client });
});

export const PATCH = withAuth(async (req, ctx, user) => {
  const body = await parseBody(req, updateClientSchema);
  const existing = await loadClient(user.orgId, ctx.params.id);

  const client = await prisma.client.update({
    where: { id: existing.id },
    data: {
      ...(body.name !== undefined ? { name: body.name } : {}),
      ...(body.email !== undefined ? { email: body.email } : {}),
    },
    select: { id: true, name: true, email: true, createdAt: true },
  });

  return json({ client });
});

export const DELETE = withRole("ADMIN", async (_req, ctx, user) => {
  const existing = await loadClient(user.orgId, ctx.params.id);

  const invoiceCount = await prisma.invoice.count({ where: tenantWhere(user, { clientId: existing.id }) });
  if (invoiceCount > 0) {
    throw new HttpError(409, "This client has invoices. Void or delete them first.");
  }

  await prisma.client.delete({ where: { id: existing.id } });
  await recordAudit(user, "client.deleted", existing.id);

  return new Response(null, { status: 204 });
});
