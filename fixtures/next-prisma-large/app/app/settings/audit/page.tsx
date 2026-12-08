import Link from "next/link";
import { redirect } from "next/navigation";
import { Card } from "@/components/ui/Card";
import { roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { tenantWhere } from "@/lib/db/scope";
import { prisma } from "@/lib/prisma";
import { paginationSchema, toSkipTake } from "@/lib/validation/common";

type AuditPageProps = {
  searchParams: { page?: string };
};

export default async function AuditPage({ searchParams }: AuditPageProps) {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/settings/audit");

  if (!roleAtLeast(user.role, "ADMIN")) {
    return (
      <Card title="Audit log">
        <p>Only workspace admins can view the audit log.</p>
      </Card>
    );
  }

  const parsed = paginationSchema.safeParse({ page: searchParams.page, perPage: 50 });
  const pagination = parsed.success ? parsed.data : { page: 1, perPage: 50 };
  const where = tenantWhere(user, {});

  const [entries, total] = await Promise.all([
    prisma.auditLog.findMany({
      where,
      orderBy: { createdAt: "desc" },
      ...toSkipTake(pagination),
      select: {
        id: true,
        action: true,
        target: true,
        createdAt: true,
        actor: { select: { name: true, email: true } },
      },
    }),
    prisma.auditLog.count({ where }),
  ]);
  const hasNext = pagination.page * pagination.perPage < total;

  return (
    <>
      <h1>Audit log</h1>
      <Card title={`${total} events`}>
        <table className="table">
          <thead>
            <tr>
              <th>When</th>
              <th>Who</th>
              <th>Action</th>
              <th>Target</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((entry) => (
              <tr key={entry.id}>
                <td>{entry.createdAt.toLocaleString()}</td>
                <td>{entry.actor.name ?? entry.actor.email}</td>
                <td>{entry.action}</td>
                <td>{entry.target ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p>
          {pagination.page > 1 && <Link href={`/settings/audit?page=${pagination.page - 1}`}>Newer</Link>}{" "}
          {hasNext && <Link href={`/settings/audit?page=${pagination.page + 1}`}>Older</Link>}
        </p>
      </Card>
    </>
  );
}
