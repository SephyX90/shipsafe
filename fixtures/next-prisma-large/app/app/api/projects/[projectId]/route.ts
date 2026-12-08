import { withAuth } from "@/lib/auth/guards";
import { recordActivity } from "@/lib/activity";
import { findProjectForUser } from "@/lib/db/projects";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { updateProjectSchema } from "@/lib/validation/projects";

export const GET = withAuth(async (_req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");

  const [client, createdBy, taskCounts] = await Promise.all([
    project.clientId
      ? prisma.client.findFirst({
          where: tenantWhere(user, { id: project.clientId }),
          select: { id: true, name: true },
        })
      : null,
    prisma.user.findUnique({ where: { id: project.createdById }, select: { id: true, name: true } }),
    prisma.task.groupBy({
      by: ["status"],
      where: { projectId: project.id, archivedAt: null },
      _count: { _all: true },
    }),
  ]);

  return json({
    project: {
      id: project.id,
      name: project.name,
      description: project.description,
      archivedAt: project.archivedAt,
      createdAt: project.createdAt,
      client,
      createdBy,
      taskCounts: Object.fromEntries(taskCounts.map((row) => [row.status, row._count._all])),
    },
  });
});

export const PATCH = withAuth(async (req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");

  const input = await parseBody(req, updateProjectSchema);

  if (input.clientId) {
    const client = await prisma.client.findFirst({
      where: tenantWhere(user, { id: input.clientId }),
      select: { id: true },
    });
    if (!client) throw new HttpError(400, "Unknown client");
  }

  const updated = await prisma.project.update({
    where: { id: project.id },
    data: {
      name: input.name,
      description: input.description,
      clientId: input.clientId,
    },
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "project.updated",
    projectId: project.id,
    data: { fields: Object.keys(input) },
  });

  return json({ project: updated });
});

export const DELETE = withAuth(async (_req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");
  if (project.archivedAt) return json({ project });

  const archived = await prisma.project.update({
    where: { id: project.id },
    data: { archivedAt: new Date() },
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "project.archived",
    projectId: project.id,
  });

  return json({ project: archived });
});
