import { recordActivity } from "@/lib/activity";
import { withApiToken } from "@/lib/auth/api-token";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { toSkipTake } from "@/lib/validation/common";
import { v1CreateProjectSchema, v1ProjectListQuerySchema } from "@/lib/validation/v1";

const projectSelect = {
  id: true,
  name: true,
  description: true,
  clientId: true,
  archivedAt: true,
  createdAt: true,
} as const;

export const GET = withApiToken("read", async (req, _ctx, caller) => {
  const { includeArchived, ...page } = parseQuery(req, v1ProjectListQuerySchema);

  const projects = await prisma.project.findMany({
    where: tenantWhere(caller, includeArchived === "true" ? {} : { archivedAt: null }),
    select: projectSelect,
    orderBy: { createdAt: "desc" },
    ...toSkipTake(page),
  });

  return json({ data: projects, page: page.page, perPage: page.perPage });
});

export const POST = withApiToken("write", async (req, _ctx, caller) => {
  if (!caller.orgId) {
    throw new HttpError(400, "This token is not tied to a workspace");
  }
  const body = await parseBody(req, v1CreateProjectSchema);

  if (body.clientId) {
    const client = await prisma.client.findFirst({
      where: tenantWhere(caller, { id: body.clientId }),
      select: { id: true },
    });
    if (!client) throw new HttpError(404, "Client not found");
  }

  const project = await prisma.project.create({
    data: {
      orgId: caller.orgId,
      name: body.name,
      description: body.description ?? null,
      clientId: body.clientId ?? null,
      createdById: caller.userId,
    },
    select: projectSelect,
  });

  await recordActivity({
    orgId: caller.orgId,
    actorId: caller.userId,
    kind: "project.created",
    projectId: project.id,
    data: { name: project.name, via: "api" },
  });

  return json({ data: project }, { status: 201 });
});
