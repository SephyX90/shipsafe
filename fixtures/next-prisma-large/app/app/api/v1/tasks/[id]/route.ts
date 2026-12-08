import { recordActivity } from "@/lib/activity";
import { withApiToken } from "@/lib/auth/api-token";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { v1UpdateTaskSchema } from "@/lib/validation/v1";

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

export const GET = withApiToken("read", async (_req, ctx, caller) => {
  const task = await prisma.task.findFirst({
    where: { id: ctx.params.id, project: { orgId: caller.orgId } },
    select: taskSelect,
  });
  if (!task) throw new HttpError(404, "Not found");

  return json({ data: task });
});

export const PATCH = withApiToken("write", async (req, ctx, caller) => {
  const body = await parseBody(req, v1UpdateTaskSchema);

  const existing = await prisma.task.findFirst({
    where: { id: ctx.params.id, project: { orgId: caller.orgId } },
    select: { id: true, status: true, projectId: true, project: { select: { orgId: true } } },
  });
  if (!existing) throw new HttpError(404, "Not found");

  if (body.assigneeId) {
    const member = await prisma.membership.findUnique({
      where: { userId_orgId: { userId: body.assigneeId, orgId: existing.project.orgId } },
      select: { id: true },
    });
    if (!member) throw new HttpError(400, "Assignee is not a member of this workspace");
  }

  const task = await prisma.task.update({
    where: { id: existing.id },
    data: {
      ...(body.title !== undefined ? { title: body.title } : {}),
      ...(body.description !== undefined ? { description: body.description } : {}),
      ...(body.status !== undefined ? { status: body.status } : {}),
      ...(body.assigneeId !== undefined ? { assigneeId: body.assigneeId } : {}),
      ...(body.dueDate !== undefined ? { dueDate: body.dueDate } : {}),
    },
    select: taskSelect,
  });

  const completed = body.status === "DONE" && existing.status !== "DONE";
  await recordActivity({
    orgId: existing.project.orgId,
    actorId: caller.userId,
    kind: completed ? "task.completed" : "task.updated",
    projectId: existing.projectId,
    data: { taskId: task.id, fields: Object.keys(body), via: "api" },
  });

  return json({ data: task });
});
