import { redirect } from "next/navigation";
import { InvoiceTable } from "@/components/invoices/InvoiceTable";
import { Card } from "@/components/ui/Card";
import { getSessionUser } from "@/lib/auth/session";
import { tenantWhere } from "@/lib/db/scope";
import { invoiceTotal } from "@/lib/invoices/totals";
import { prisma } from "@/lib/prisma";
import { idSchema } from "@/lib/validation/common";

type PageProps = { searchParams: { clientId?: string } };

export default async function InvoicesPage({ searchParams }: PageProps) {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/invoices");

  const clientFilter = idSchema.safeParse(searchParams.clientId);

  const invoices = await prisma.invoice.findMany({
    where: tenantWhere(user, clientFilter.success ? { clientId: clientFilter.data } : {}),
    select: {
      id: true,
      number: true,
      status: true,
      currency: true,
      dueAt: true,
      client: { select: { name: true } },
      lines: { select: { quantity: true, unitAmount: true } },
    },
    orderBy: { createdAt: "desc" },
    take: 100,
  });

  return (
    <>
      <h1>Invoices</h1>
      <Card>
        <InvoiceTable
          invoices={invoices.map((invoice) => ({
            id: invoice.id,
            number: invoice.number,
            status: invoice.status,
            currency: invoice.currency,
            dueAt: invoice.dueAt,
            clientName: invoice.client.name,
            total: invoiceTotal(invoice.lines),
          }))}
        />
      </Card>
    </>
  );
}
