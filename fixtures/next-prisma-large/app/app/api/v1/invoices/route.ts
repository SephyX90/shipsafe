import { withApiToken } from "@/lib/auth/api-token";
import { tenantWhere } from "@/lib/db/scope";
import { json, parseQuery } from "@/lib/http";
import { invoiceTotal } from "@/lib/invoices/totals";
import { prisma } from "@/lib/prisma";
import { toSkipTake } from "@/lib/validation/common";
import { v1ListQuerySchema } from "@/lib/validation/v1";

export const GET = withApiToken("read", async (req, _ctx, caller) => {
  const page = parseQuery(req, v1ListQuerySchema);

  const invoices = await prisma.invoice.findMany({
    where: tenantWhere(caller, {}),
    select: {
      id: true,
      number: true,
      status: true,
      currency: true,
      issuedAt: true,
      dueAt: true,
      clientId: true,
      lines: { select: { description: true, quantity: true, unitAmount: true } },
    },
    orderBy: { createdAt: "desc" },
    ...toSkipTake(page),
  });

  return json({
    data: invoices.map((invoice) => ({ ...invoice, total: invoiceTotal(invoice.lines) })),
    page: page.page,
    perPage: page.perPage,
  });
});
