import { withAuth } from "@/lib/auth/guards";
import { HttpError } from "@/lib/http";
import { renderInvoiceHtml } from "@/lib/invoices/template";
import { renderInvoicePdf } from "@/lib/pdf";
import { prisma } from "@/lib/prisma";
import { rateLimit } from "@/lib/rate-limit";

export const GET = withAuth(async (_req, ctx, user) => {
  if (!rateLimit(`invoice-pdf:${user.id}`, 30, 60).ok) {
    throw new HttpError(429, "Too many requests");
  }

  const invoice = await prisma.invoice.findUnique({
    where: { id: ctx.params.id },
    include: { client: true, lines: true },
  });
  if (!invoice || invoice.client.orgId !== invoice.orgId) throw new HttpError(404, "Invoice not found");

  const pdf = await renderInvoicePdf(renderInvoiceHtml(invoice));
  const filename = `invoice-${invoice.number.replace(/[^A-Za-z0-9-]/g, "")}.pdf`;

  return new Response(pdf, {
    headers: {
      "Content-Type": "application/pdf",
      "Content-Disposition": `attachment; filename="${filename}"`,
      "Cache-Control": "private, no-store",
    },
  });
});
