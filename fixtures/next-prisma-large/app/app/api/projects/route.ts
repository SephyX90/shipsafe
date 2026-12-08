import { withAuth } from "@/lib/auth/guards";
import { recordActivity } from "@/lib/activity";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody, parseQuery } from "@/lib/http";
import { getPlan } from "@/lib/plans";
import { prisma } from "@/lib/prisma";
import { toSkipTake } from "@/lib/validation/common";
import { createProjectSchema, projectListQuerySchema } from "@/lib/validation/projects";

export const GET = withAuth(async (req, _ctx, user) => {
  const query = parseQuery(req, projectListQuerySchema);
  const where = tenantWhere(user, {
    archivedAt: query.archived === "1" ? { not: null } : null,
  });

  const [projects, total] = await Promise.all([
    prisma.project.findMany({
      where,
      select: {
        id: true,
        name: true,
        description: true,
        archivedAt: true,
        createdAt: true,
        client: { select: { id: true, name: true } },
        createdBy: { select: { id: true, name: true } },
        _count: { select: { tasks: { where: { archivedAt: null } } } },
      },
      orderBy: { createdAt: "desc" },
      ...toSkipTake(query),
    }),
    prisma.project.count({ where }),
  ]);

  return json({ projects, total, page: query.page, perPage: query.perPage });
});

export const POST = withAuth(async (req, _ctx, user) => {
  const input = await parseBody(req, createProjectSchema);

  if (input.clientId) {
    const client = await prisma.client.findFirst({
      where: tenantWhere(user, { id: input.clientId }),
      select: { id: true },
    });
    if (!client) throw new HttpError(400, "Unknown client");
  }

  const org = await prisma.org.findUnique({ where: { id: user.orgId }, select: { plan: true } });
  const limit = getPlan(org?.plan ?? "free").projectLimit;
  if (limit !== null) {
    const active = await prisma.project.count({ where: tenantWhere(user, { archivedAt: null }) });
    if (active >= limit) {
      throw new HttpError(402, `Your plan allows ${limit} active projects. Upgrade to add more.`);
    }
  }

  const project = await prisma.project.create({
    data: {
      orgId: user.orgId,
      name: input.name,
      description: input.description ?? null,
      clientId: input.clientId ?? null,
      createdById: user.id,
    },
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "project.created",
    projectId: project.id,
    data: { name: project.name },
  });

  return json({ project }, { status: 201 });
});
