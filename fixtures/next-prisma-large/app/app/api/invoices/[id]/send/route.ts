import { withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json } from "@/lib/http";
import { formatMoney, invoiceTotal } from "@/lib/invoices/totals";
import { sendMail } from "@/lib/mail";
import { prisma } from "@/lib/prisma";

export const POST = withRole("ADMIN", async (_req, ctx, user) => {
  const invoice = await prisma.invoice.findFirst({
    where: tenantWhere(user, { id: ctx.params.id }),
    select: {
      id: true,
      number: true,
      status: true,
      currency: true,
      dueAt: true,
      org: { select: { name: true } },
      client: { select: { name: true, email: true } },
      lines: { select: { description: true, quantity: true, unitAmount: true } },
    },
  });
  if (!invoice) throw new HttpError(404, "Invoice not found");
  if (invoice.status === "VOID" || invoice.status === "PAID") {
    throw new HttpError(409, "This invoice can no longer be sent");
  }
  if (!invoice.client.email) {
    throw new HttpError(400, "Add an email address to this client first");
  }
  if (invoice.lines.length === 0) {
    throw new HttpError(400, "Add at least one line before sending");
  }

  const total = formatMoney(invoiceTotal(invoice.lines), invoice.currency);
  const due = invoice.dueAt ? invoice.dueAt.toISOString().slice(0, 10) : "on receipt";

  await sendMail({
    to: invoice.client.email,
    subject: `Invoice ${invoice.number} from ${invoice.org.name}`,
    text: [
      `Hi ${invoice.client.name},`,
      "",
      `${invoice.org.name} has sent you invoice ${invoice.number} for ${total}.`,
      `Payment is due ${due}.`,
      "",
      ...invoice.lines.map((line) => `- ${line.description} x ${line.quantity}`),
    ].join("\n"),
  });

  const now = new Date();
  await prisma.invoice.update({
    where: { id: invoice.id },
    data: { status: "SENT", issuedAt: now },
  });

  await recordAudit(user, "invoice.sent", invoice.id, { to: invoice.client.email });
  return json({ ok: true, sentAt: now.toISOString() });
});
