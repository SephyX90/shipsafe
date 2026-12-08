import { notFound, redirect } from "next/navigation";
import { OrgSearch } from "@/components/admin/OrgSearch";
import { Card } from "@/components/ui/Card";
import { getSessionUser } from "@/lib/auth/session";
import { prisma } from "@/lib/prisma";

export default async function AdminPage() {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/admin");
  if (!user.isStaff) notFound();

  const [orgCount, userCount, paidCount] = await Promise.all([
    prisma.org.count(),
    prisma.user.count(),
    prisma.org.count({ where: { plan: { not: "free" } } }),
  ]);

  return (
    <>
      <h1>Staff console</h1>
      <div className="grid">
        <Card title="Workspaces">
          <p className="price">{orgCount}</p>
        </Card>
        <Card title="Paid workspaces">
          <p className="price">{paidCount}</p>
        </Card>
        <Card title="Users">
          <p className="price">{userCount}</p>
        </Card>
      </div>
      <Card title="Find a workspace">
        <OrgSearch />
      </Card>
    </>
  );
}
