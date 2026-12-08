import { withAuth } from "@/lib/auth/guards";
import { ORG_COOKIE } from "@/lib/auth/session";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { switchOrgSchema } from "@/lib/validation/org";

export const POST = withAuth(async (req, _ctx, user) => {
  const { orgId } = await parseBody(req, switchOrgSchema);

  const membership = await prisma.membership.findUnique({
    where: { userId_orgId: { userId: user.id, orgId } },
    select: { orgId: true, role: true, org: { select: { name: true } } },
  });
  if (!membership) throw new HttpError(404, "Workspace not found");

  const res = json({ orgId: membership.orgId, name: membership.org.name, role: membership.role });
  res.cookies.set(ORG_COOKIE, membership.orgId, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 60 * 60 * 24 * 365,
  });
  return res;
});
