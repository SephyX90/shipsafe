import { withRole } from "@/lib/auth/guards";
import { roleAtLeast } from "@/lib/auth/roles";
import { recordAudit } from "@/lib/audit";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody } from "@/lib/http";
import { notifyInvite } from "@/lib/notifications";
import { prisma } from "@/lib/prisma";
import { randomToken, sha256 } from "@/lib/tokens";
import { appUrl } from "@/lib/urls";
import { createInviteSchema } from "@/lib/validation/org";

const INVITE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

const inviteSelect = {
  id: true,
  email: true,
  role: true,
  expiresAt: true,
  invitedBy: { select: { id: true, name: true } },
} as const;

export const GET = withRole("ADMIN", async (_req, _ctx, user) => {
  const invites = await prisma.invite.findMany({
    where: tenantWhere(user, { acceptedAt: null, expiresAt: { gt: new Date() } }),
    orderBy: { expiresAt: "desc" },
    select: inviteSelect,
  });

  return json({ invites });
});

export const POST = withRole("ADMIN", async (req, _ctx, user) => {
  const { email, role } = await parseBody(req, createInviteSchema);

  if (role === "OWNER" && !roleAtLeast(user.role, "OWNER")) {
    throw new HttpError(403, "Only owners can invite someone as an owner");
  }

  const existing = await prisma.membership.findFirst({
    where: tenantWhere(user, { user: { email } }),
    select: { id: true },
  });
  if (existing) {
    throw new HttpError(409, "This person is already a member of the workspace");
  }

  const org = await prisma.org.findUnique({
    where: { id: user.orgId },
    select: { id: true, name: true },
  });
  if (!org) throw new HttpError(404, "Not found");

  const token = randomToken();
  const invite = await prisma.invite.create({
    data: {
      orgId: org.id,
      email,
      role,
      tokenHash: sha256(token),
      invitedById: user.id,
      expiresAt: new Date(Date.now() + INVITE_TTL_MS),
    },
    select: inviteSelect,
  });

  await notifyInvite(email, org.name, user.name, appUrl(`/invite/${token}`));
  await recordAudit(user, "invite.created", invite.id, { email, role });

  return json({ invite }, { status: 201 });
});
