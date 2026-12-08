import { withAuth } from "@/lib/auth/guards";
import { findProjectForUser } from "@/lib/db/projects";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json } from "@/lib/http";
import { prisma } from "@/lib/prisma";

export const GET = withAuth(async (_req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");

  const events = await prisma.activityEvent.findMany({
    where: tenantWhere(user, { projectId: project.id }),
    include: { actor: true },
    orderBy: { createdAt: "desc" },
    take: 50,
  });

  return json({ events });
});
