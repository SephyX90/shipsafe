import { redirect } from "next/navigation";
import { TokenList } from "@/components/settings/TokenList";
import { Card } from "@/components/ui/Card";
import { roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { prisma } from "@/lib/prisma";

function iso(value: Date | null): string | null {
  return value ? value.toISOString() : null;
}

export default async function TokensPage() {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/settings/tokens");

  const tokens = await prisma.apiToken.findMany({
    where: { userId: user.id, revokedAt: null },
    orderBy: { createdAt: "desc" },
    select: {
      id: true,
      name: true,
      orgId: true,
      scopes: true,
      lastUsedAt: true,
      expiresAt: true,
      createdAt: true,
    },
  });

  return (
    <>
      <h1>API tokens</h1>
      <Card title="Your tokens">
        <p>
          Tokens let scripts and integrations use the Cadence API. Personal tokens can reach every workspace you
          belong to; workspace tokens act on a single workspace.
        </p>
        <TokenList
          tokens={tokens.map((t) => ({
            ...t,
            lastUsedAt: iso(t.lastUsedAt),
            expiresAt: iso(t.expiresAt),
            createdAt: t.createdAt.toISOString(),
          }))}
          canCreateWorkspaceTokens={roleAtLeast(user.role, "ADMIN")}
        />
      </Card>
    </>
  );
}
