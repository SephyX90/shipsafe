import { recordActivity } from "@/lib/activity";
import { withApiToken } from "@/lib/auth/api-token";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { v1UpdateProjectSchema } from "@/lib/validation/v1";

const projectSelect = {
  id: true,
  name: true,
  description: true,
  clientId: true,
  archivedAt: true,
  createdAt: true,
  _count: { select: { tasks: true } },
} as const;

export const GET = withApiToken("read", async (_req, ctx, caller) => {
  const project = await prisma.project.findFirst({
    where: tenantWhere(caller, { id: ctx.params.id }),
    select: projectSelect,
  });
  if (!project) throw new HttpError(404, "Not found");

  return json({ data: project });
});

export const PATCH = withApiToken("write", async (req, ctx, caller) => {
  const body = await parseBody(req, v1UpdateProjectSchema);

  const existing = await prisma.project.findFirst({
    where: tenantWhere(caller, { id: ctx.params.id }),
    select: { id: true, orgId: true, archivedAt: true },
  });
  if (!existing) throw new HttpError(404, "Not found");

  const project = await prisma.project.update({
    where: { id: existing.id },
    data: {
      ...(body.name !== undefined ? { name: body.name } : {}),
      ...(body.description !== undefined ? { description: body.description } : {}),
      ...(body.archived !== undefined
        ? { archivedAt: body.archived ? existing.archivedAt ?? new Date() : null }
        : {}),
    },
    select: projectSelect,
  });

  await recordActivity({
    orgId: existing.orgId,
    actorId: caller.userId,
    kind: body.archived ? "project.archived" : "project.updated",
    projectId: project.id,
    data: { fields: Object.keys(body), via: "api" },
  });

  return json({ data: project });
});
