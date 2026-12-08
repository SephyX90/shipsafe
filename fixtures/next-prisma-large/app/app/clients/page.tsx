import Link from "next/link";
import { redirect } from "next/navigation";
import { ClientForm } from "@/components/clients/ClientForm";
import { Card } from "@/components/ui/Card";
import { getSessionUser } from "@/lib/auth/session";
import { tenantWhere } from "@/lib/db/scope";
import { prisma } from "@/lib/prisma";

export default async function ClientsPage() {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/clients");

  const clients = await prisma.client.findMany({
    where: tenantWhere(user, {}),
    select: {
      id: true,
      name: true,
      email: true,
      _count: { select: { projects: true, invoices: true } },
    },
    orderBy: { name: "asc" },
    take: 200,
  });

  return (
    <>
      <h1>Clients</h1>
      <Card title="New client">
        <ClientForm />
      </Card>
      <Card title={`${clients.length} ${clients.length === 1 ? "client" : "clients"}`}>
        {clients.length === 0 ? (
          <p className="muted">Add your first client to start invoicing.</p>
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Email</th>
                <th className="num">Projects</th>
                <th className="num">Invoices</th>
              </tr>
            </thead>
            <tbody>
              {clients.map((client) => (
                <tr key={client.id}>
                  <td>{client.name}</td>
                  <td>{client.email ?? <span className="muted">-</span>}</td>
                  <td className="num">{client._count.projects}</td>
                  <td className="num">
                    <Link href={`/invoices?clientId=${client.id}`}>{client._count.invoices}</Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}
