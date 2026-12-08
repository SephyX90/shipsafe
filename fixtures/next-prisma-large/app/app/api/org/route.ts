import { Prisma } from "@prisma/client";
import { withAuth, withRole } from "@/lib/auth/guards";
import { recordAudit } from "@/lib/audit";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { updateOrgSchema } from "@/lib/validation/org";

const orgSelect = {
  id: true,
  name: true,
  slug: true,
  plan: true,
  createdAt: true,
} as const;

export const GET = withAuth(async (_req, _ctx, user) => {
  const org = await prisma.org.findUnique({
    where: { id: user.orgId },
    select: orgSelect,
  });
  if (!org) throw new HttpError(404, "Not found");

  return json({ org, role: user.role });
});

export const PATCH = withRole("ADMIN", async (req, _ctx, user) => {
  const data = await parseBody(req, updateOrgSchema);

  try {
    const org = await prisma.org.update({
      where: { id: user.orgId },
      data: { ...data },
      select: orgSelect,
    });

    await recordAudit(user, "org.updated", org.id, { fields: Object.keys(data) });
    return json({ org });
  } catch (err) {
    if (err instanceof Prisma.PrismaClientKnownRequestError && err.code === "P2002") {
      throw new HttpError(409, "That workspace URL is already taken");
    }
    throw err;
  }
});
