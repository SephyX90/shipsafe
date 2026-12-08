import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { Card } from "@/components/ui/Card";
import { ROLE_LABELS } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { getPlan } from "@/lib/plans";
import { prisma } from "@/lib/prisma";

type PageProps = { params: { id: string } };

export default async function AdminOrgPage({ params }: PageProps) {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/admin");
  if (!user.isStaff) notFound();

  const org = await prisma.org.findUnique({
    where: { id: params.id },
    select: {
      id: true,
      name: true,
      slug: true,
      plan: true,
      stripeCustomerId: true,
      createdAt: true,
      memberships: {
        select: {
          role: true,
          createdAt: true,
          user: { select: { id: true, email: true, name: true } },
        },
        orderBy: { createdAt: "asc" },
      },
      _count: { select: { projects: true, clients: true, invoices: true } },
    },
  });
  if (!org) notFound();

  return (
    <>
      <p>
        <Link href="/admin">Back to staff console</Link>
      </p>
      <h1>{org.name}</h1>
      <p className="muted">
        {org.slug} · created {org.createdAt.toISOString().slice(0, 10)}
      </p>

      <div className="grid">
        <Card title="Plan">
          <p className="price">{getPlan(org.plan).name}</p>
          <p className="muted">{org.stripeCustomerId ? `Stripe customer ${org.stripeCustomerId}` : "No billing account"}</p>
        </Card>
        <Card title="Usage">
          <ul>
            <li>{org._count.projects} projects</li>
            <li>{org._count.clients} clients</li>
            <li>{org._count.invoices} invoices</li>
          </ul>
        </Card>
      </div>

      <Card title={`Members (${org.memberships.length})`}>
        <table className="table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Email</th>
              <th>Role</th>
              <th>Joined</th>
            </tr>
          </thead>
          <tbody>
            {org.memberships.map((membership) => (
              <tr key={membership.user.id}>
                <td>{membership.user.name ?? "-"}</td>
                <td>{membership.user.email}</td>
                <td>{ROLE_LABELS[membership.role]}</td>
                <td>{membership.createdAt.toISOString().slice(0, 10)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </>
  );
}
