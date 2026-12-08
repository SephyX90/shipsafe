import { recordActivity } from "@/lib/activity";
import { withApiToken } from "@/lib/auth/api-token";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { toSkipTake } from "@/lib/validation/common";
import { v1CreateTaskSchema, v1TaskListQuerySchema } from "@/lib/validation/v1";

const taskSelect = {
  id: true,
  projectId: true,
  title: true,
  description: true,
  status: true,
  dueDate: true,
  createdAt: true,
  updatedAt: true,
  assignee: { select: { id: true, name: true } },
} as const;

export const GET = withApiToken("read", async (req, ctx, caller) => {
  const { status, ...page } = parseQuery(req, v1TaskListQuerySchema);

  const project = await prisma.project.findFirst({
    where: tenantWhere(caller, { id: ctx.params.id }),
    select: { id: true },
  });
  if (!project) throw new HttpError(404, "Not found");

  const tasks = await prisma.task.findMany({
    where: { projectId: project.id, archivedAt: null, ...(status ? { status } : {}) },
    select: taskSelect,
    orderBy: { createdAt: "asc" },
    ...toSkipTake(page),
  });

  return json({ data: tasks, page: page.page, perPage: page.perPage });
});

export const POST = withApiToken("write", async (req, ctx, caller) => {
  if (!caller.orgId) {
    throw new HttpError(400, "This token is not tied to a workspace");
  }
  const body = await parseBody(req, v1CreateTaskSchema);

  const project = await prisma.project.findFirst({
    where: tenantWhere(caller, { id: ctx.params.id }),
    select: { id: true, orgId: true },
  });
  if (!project) throw new HttpError(404, "Not found");

  if (body.assigneeId) {
    const member = await prisma.membership.findUnique({
      where: { userId_orgId: { userId: body.assigneeId, orgId: project.orgId } },
      select: { id: true },
    });
    if (!member) throw new HttpError(400, "Assignee is not a member of this workspace");
  }

  const task = await prisma.task.create({
    data: {
      projectId: project.id,
      title: body.title,
      description: body.description ?? null,
      status: body.status,
      assigneeId: body.assigneeId ?? null,
      dueDate: body.dueDate ?? null,
    },
    select: taskSelect,
  });

  await recordActivity({
    orgId: project.orgId,
    actorId: caller.userId,
    kind: "task.created",
    projectId: project.id,
    data: { taskId: task.id, title: task.title, via: "api" },
  });

  return json({ data: task }, { status: 201 });
});
