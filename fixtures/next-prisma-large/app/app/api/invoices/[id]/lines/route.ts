import { withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { deleteLineQuerySchema, invoiceLineSchema } from "@/lib/validation/invoices";

async function requireDraftInvoice(orgId: string, id: string) {
  const invoice = await prisma.invoice.findFirst({
    where: tenantWhere({ orgId }, { id }),
    select: { id: true, status: true },
  });
  if (!invoice) throw new HttpError(404, "Invoice not found");
  if (invoice.status !== "DRAFT") {
    throw new HttpError(409, "Only draft invoices can be edited");
  }
  return invoice;
}

export const POST = withRole("ADMIN", async (req, ctx, user) => {
  const body = await parseBody(req, invoiceLineSchema);
  const invoice = await requireDraftInvoice(user.orgId, ctx.params.id);

  const line = await prisma.invoiceLine.create({
    data: {
      invoiceId: invoice.id,
      description: body.description,
      quantity: body.quantity,
      unitAmount: body.unitAmount,
    },
    select: { id: true, description: true, quantity: true, unitAmount: true },
  });

  await recordAudit(user, "invoice.line_added", invoice.id, { lineId: line.id });
  return json({ line }, { status: 201 });
});

export const DELETE = withRole("ADMIN", async (req, ctx, user) => {
  const { lineId } = parseQuery(req, deleteLineQuerySchema);
  const invoice = await requireDraftInvoice(user.orgId, ctx.params.id);

  const { count } = await prisma.invoiceLine.deleteMany({
    where: { id: lineId, invoiceId: invoice.id },
  });
  if (count === 0) throw new HttpError(404, "Line not found");

  await recordAudit(user, "invoice.line_removed", invoice.id, { lineId });
  return new Response(null, { status: 204 });
});
