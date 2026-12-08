import { generateApiToken } from "@/lib/auth/api-token";
import { withAuth } from "@/lib/auth/guards";
import { roleAtLeast } from "@/lib/auth/roles";
import { recordAudit } from "@/lib/audit";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { createTokenSchema } from "@/lib/validation/account";

const tokenSelect = {
  id: true,
  name: true,
  orgId: true,
  scopes: true,
  lastUsedAt: true,
  expiresAt: true,
  createdAt: true,
} as const;

export const GET = withAuth(async (_req, _ctx, user) => {
  const tokens = await prisma.apiToken.findMany({
    where: { userId: user.id, revokedAt: null },
    orderBy: { createdAt: "desc" },
    select: tokenSelect,
  });

  return json({ tokens });
});

export const POST = withAuth(async (req, _ctx, user) => {
  const body = await parseBody(req, createTokenSchema);

  if (body.workspace && !roleAtLeast(user.role, "ADMIN")) {
    throw new HttpError(403, "Only admins can create workspace tokens");
  }

  const { token, tokenHash } = generateApiToken();
  const created = await prisma.apiToken.create({
    data: {
      userId: user.id,
      orgId: body.workspace ? user.orgId : null,
      name: body.name,
      scopes: body.scopes,
      tokenHash,
    },
    select: tokenSelect,
  });

  if (body.workspace) {
    await recordAudit(user, "api_token.created", created.id, { name: created.name, scopes: created.scopes });
  }

  return json({ token, apiToken: created }, { status: 201 });
});
