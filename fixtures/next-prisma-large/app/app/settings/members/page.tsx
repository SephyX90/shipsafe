import { redirect } from "next/navigation";
import { InviteForm } from "@/components/settings/InviteForm";
import { MemberTable } from "@/components/settings/MemberTable";
import { Card } from "@/components/ui/Card";
import { ROLE_LABELS, roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { tenantWhere } from "@/lib/db/scope";
import { prisma } from "@/lib/prisma";

export default async function MembersPage() {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/settings/members");

  const isAdmin = roleAtLeast(user.role, "ADMIN");

  const [members, invites] = await Promise.all([
    prisma.membership.findMany({
      where: tenantWhere(user, {}),
      orderBy: { createdAt: "asc" },
      select: {
        id: true,
        role: true,
        createdAt: true,
        user: { select: { id: true, name: true, email: true } },
      },
    }),
    isAdmin
      ? prisma.invite.findMany({
          where: tenantWhere(user, { acceptedAt: null, expiresAt: { gt: new Date() } }),
          orderBy: { expiresAt: "desc" },
          select: { id: true, email: true, role: true, expiresAt: true },
        })
      : Promise.resolve([]),
  ]);

  return (
    <>
      <h1>Members</h1>

      <Card title={`${members.length} ${members.length === 1 ? "member" : "members"}`}>
        <MemberTable
          members={members.map((m) => ({ ...m, createdAt: m.createdAt.toISOString() }))}
          viewerId={user.id}
          viewerRole={user.role}
        />
      </Card>

      {isAdmin && (
        <Card title="Invite people">
          <InviteForm viewerRole={user.role} />
          {invites.length > 0 && (
            <table className="table">
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Expires</th>
                </tr>
              </thead>
              <tbody>
                {invites.map((invite) => (
                  <tr key={invite.id}>
                    <td>{invite.email}</td>
                    <td>{ROLE_LABELS[invite.role]}</td>
                    <td>{invite.expiresAt.toLocaleDateString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      )}
    </>
  );
}
