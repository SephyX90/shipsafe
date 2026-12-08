import { Prisma } from "@prisma/client";
import { withAuth, withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody, parseQuery } from "@/lib/http";
import { invoiceTotal, nextInvoiceNumber } from "@/lib/invoices/totals";
import { prisma } from "@/lib/prisma";
import { toSkipTake } from "@/lib/validation/common";
import { createInvoiceSchema, listInvoicesQuerySchema } from "@/lib/validation/invoices";

export const GET = withAuth(async (req, _ctx, user) => {
  const { status, clientId, ...page } = parseQuery(req, listInvoicesQuerySchema);

  const invoices = await prisma.invoice.findMany({
    where: tenantWhere(user, {
      ...(status ? { status } : {}),
      ...(clientId ? { clientId } : {}),
    }),
    select: {
      id: true,
      number: true,
      status: true,
      currency: true,
      issuedAt: true,
      dueAt: true,
      createdAt: true,
      client: { select: { id: true, name: true } },
      lines: { select: { quantity: true, unitAmount: true } },
    },
    orderBy: { createdAt: "desc" },
    ...toSkipTake(page),
  });

  return json({
    invoices: invoices.map(({ lines, ...invoice }) => ({ ...invoice, total: invoiceTotal(lines) })),
  });
});

export const POST = withRole("ADMIN", async (req, _ctx, user) => {
  const body = await parseBody(req, createInvoiceSchema);

  const client = await prisma.client.findFirst({
    where: tenantWhere(user, { id: body.clientId }),
    select: { id: true },
  });
  if (!client) throw new HttpError(404, "Client not found");

  const number =
    body.number ?? nextInvoiceNumber(await prisma.invoice.count({ where: tenantWhere(user, {}) }));

  try {
    const invoice = await prisma.invoice.create({
      data: {
        orgId: user.orgId,
        clientId: client.id,
        number,
        currency: body.currency,
        dueAt: body.dueAt ?? null,
      },
      select: { id: true, number: true, status: true, currency: true, dueAt: true, clientId: true },
    });

    await recordAudit(user, "invoice.created", invoice.id, { number });
    return json({ invoice }, { status: 201 });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      throw new HttpError(409, `Invoice number ${number} is already in use`);
    }
    throw err;
  }
});
