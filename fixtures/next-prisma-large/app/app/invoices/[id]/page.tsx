import { notFound, redirect } from "next/navigation";
import { InvoiceEditor } from "@/components/invoices/InvoiceEditor";
import { Card } from "@/components/ui/Card";
import { roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { tenantWhere } from "@/lib/db/scope";
import { prisma } from "@/lib/prisma";

type PageProps = { params: { id: string } };

export default async function InvoicePage({ params }: PageProps) {
  const user = await getSessionUser();
  if (!user) redirect(`/login?next=/invoices/${encodeURIComponent(params.id)}`);

  const invoice = await prisma.invoice.findFirst({
    where: tenantWhere(user, { id: params.id }),
    select: {
      id: true,
      number: true,
      status: true,
      currency: true,
      issuedAt: true,
      dueAt: true,
      client: { select: { name: true, email: true } },
      lines: { select: { id: true, description: true, quantity: true, unitAmount: true } },
    },
  });
  if (!invoice) notFound();

  return (
    <>
      <h1>Invoice {invoice.number}</h1>
      <p className="muted">
        {invoice.client.name}
        {invoice.client.email ? ` (${invoice.client.email})` : ""} · {invoice.status}
        {invoice.dueAt ? ` · due ${invoice.dueAt.toISOString().slice(0, 10)}` : ""}
      </p>
      <Card>
        <InvoiceEditor
          canEdit={roleAtLeast(user.role, "ADMIN")}
          invoice={{
            id: invoice.id,
            status: invoice.status,
            currency: invoice.currency,
            lines: invoice.lines,
          }}
        />
      </Card>
    </>
  );
}
