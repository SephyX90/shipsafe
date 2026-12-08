import { withAuth } from "@/lib/auth/guards";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { profileSchema } from "@/lib/validation/account";

const profileSelect = {
  id: true,
  email: true,
  name: true,
  avatarKey: true,
  emailVerifiedAt: true,
  createdAt: true,
} as const;

export const GET = withAuth(async (_req, _ctx, user) => {
  const profile = await prisma.user.findUnique({
    where: { id: user.id },
    select: profileSelect,
  });
  if (!profile) throw new HttpError(404, "Not found");

  return json({ profile, workspace: { id: user.orgId, role: user.role } });
});

export const PATCH = withAuth(async (req, _ctx, user) => {
  const data = await parseBody(req, profileSchema);

  const profile = await prisma.user.update({
    where: { id: user.id },
    data,
    select: profileSelect,
  });

  return json({ profile });
});
