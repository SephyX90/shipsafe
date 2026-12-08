import Link from "next/link";
import { redirect } from "next/navigation";
import { prisma } from "@/lib/prisma";
import { getCurrentUser } from "@/lib/session";
import { TicketTable } from "@/components/TicketTable";
import { NewTicketForm } from "@/components/NewTicketForm";

export default async function DashboardPage() {
  const user = await getCurrentUser();
  if (!user) redirect("/login");

  const [org, tickets] = await Promise.all([
    prisma.organization.findUniqueOrThrow({ where: { id: user.orgId }, select: { name: true, plan: true } }),
    prisma.ticket.findMany({
      where: { orgId: user.orgId, status: { in: ["OPEN", "PENDING"] } },
      orderBy: { createdAt: "desc" },
      take: 50,
      select: {
        id: true,
        subject: true,
        status: true,
        priority: true,
        requesterEmail: true,
        createdAt: true,
        assignee: { select: { name: true } },
      },
    }),
  ]);

  return (
    <main className="container">
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <h1>{org.name}</h1>
        <nav style={{ display: "flex", gap: 16 }}>
          <Link href="/dashboard/team">Team</Link>
          <a href={`/api/export/tickets?orgId=${user.orgId}`}>Export CSV</a>
          {user.isStaff && <Link href="/staff">Staff console</Link>}
        </nav>
      </header>

      <NewTicketForm />
      <TicketTable tickets={tickets} />
    </main>
  );
}
