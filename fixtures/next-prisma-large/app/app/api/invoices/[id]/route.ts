import { withAuth, withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody } from "@/lib/http";
import { invoiceTotal } from "@/lib/invoices/totals";
import { prisma } from "@/lib/prisma";
import { updateInvoiceSchema } from "@/lib/validation/invoices";

const invoiceSelect = {
  id: true,
  number: true,
  status: true,
  currency: true,
  issuedAt: true,
  dueAt: true,
  createdAt: true,
  client: { select: { id: true, name: true, email: true } },
  lines: { select: { id: true, description: true, quantity: true, unitAmount: true } },
} as const;

async function requireInvoice(orgId: string, id: string) {
  const invoice = await prisma.invoice.findFirst({
    where: tenantWhere({ orgId }, { id }),
    select: { id: true, status: true },
  });
  if (!invoice) throw new HttpError(404, "Invoice not found");
  return invoice;
}

export const GET = withAuth(async (_req, ctx, user) => {
  const invoice = await prisma.invoice.findFirst({
    where: tenantWhere(user, { id: ctx.params.id }),
    select: invoiceSelect,
  });
  if (!invoice) throw new HttpError(404, "Invoice not found");

  return json({ invoice: { ...invoice, total: invoiceTotal(invoice.lines) } });
});

export const PATCH = withRole("ADMIN", async (req, ctx, user) => {
  const body = await parseBody(req, updateInvoiceSchema);
  const existing = await requireInvoice(user.orgId, ctx.params.id);

  const invoice = await prisma.invoice.update({
    where: { id: existing.id },
    data: {
      ...(body.status !== undefined ? { status: body.status } : {}),
      ...(body.currency !== undefined ? { currency: body.currency } : {}),
      ...(body.issuedAt !== undefined ? { issuedAt: body.issuedAt } : {}),
      ...(body.dueAt !== undefined ? { dueAt: body.dueAt } : {}),
    },
    select: invoiceSelect,
  });

  await recordAudit(user, "invoice.updated", invoice.id, { fields: Object.keys(body) });
  return json({ invoice: { ...invoice, total: invoiceTotal(invoice.lines) } });
});

export const DELETE = withRole("ADMIN", async (_req, ctx, user) => {
  const existing = await requireInvoice(user.orgId, ctx.params.id);
  if (existing.status === "SENT" || existing.status === "PAID") {
    throw new HttpError(409, "Sent or paid invoices can only be voided");
  }

  await prisma.invoice.delete({ where: { id: existing.id } });
  await recordAudit(user, "invoice.deleted", existing.id);

  return new Response(null, { status: 204 });
});
