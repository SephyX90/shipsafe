import Link from "next/link";
import { redirect } from "next/navigation";
import { WorkspaceSwitcher } from "@/components/settings/WorkspaceSwitcher";
import { Card } from "@/components/ui/Card";
import { ROLE_LABELS, roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { getPlan } from "@/lib/plans";
import { prisma } from "@/lib/prisma";

export default async function SettingsPage() {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/settings");

  const [org, memberships] = await Promise.all([
    prisma.org.findUnique({
      where: { id: user.orgId },
      select: { id: true, name: true, slug: true, plan: true },
    }),
    prisma.membership.findMany({
      where: { userId: user.id },
      orderBy: { createdAt: "asc" },
      select: { org: { select: { id: true, name: true } } },
    }),
  ]);
  if (!org) redirect("/dashboard");

  const isAdmin = roleAtLeast(user.role, "ADMIN");

  return (
    <>
      <h1>Settings</h1>

      <Card title="Profile">
        <dl>
          <dt>Name</dt>
          <dd>{user.name ?? "Not set"}</dd>
          <dt>Email</dt>
          <dd>{user.email}</dd>
        </dl>
        <p>
          <Link href="/settings/tokens">API tokens</Link>
        </p>
      </Card>

      <Card
        title="Workspace"
        actions={
          <WorkspaceSwitcher workspaces={memberships.map((m) => m.org)} currentId={org.id} />
        }
      >
        <dl>
          <dt>Name</dt>
          <dd>{org.name}</dd>
          <dt>URL</dt>
          <dd>cadence.app/{org.slug}</dd>
          <dt>Plan</dt>
          <dd>{getPlan(org.plan).name}</dd>
          <dt>Your role</dt>
          <dd>{ROLE_LABELS[user.role]}</dd>
        </dl>
        <ul>
          <li>
            <Link href="/settings/members">Members and invitations</Link>
          </li>
          {isAdmin && (
            <li>
              <Link href="/settings/audit">Audit log</Link>
            </li>
          )}
          {isAdmin && (
            <li>
              <Link href="/billing">Billing</Link>
            </li>
          )}
        </ul>
      </Card>
    </>
  );
}
