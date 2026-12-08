import { withAuth } from "@/lib/auth/guards";
import { recordActivity } from "@/lib/activity";
import { findProjectForUser } from "@/lib/db/projects";
import { findTaskInProject, personSelect, requireAssignableMember } from "@/lib/db/tasks";
import { HttpError, json, parseBody } from "@/lib/http";
import { notifyTaskAssigned } from "@/lib/notifications";
import { prisma } from "@/lib/prisma";
import { updateTaskSchema } from "@/lib/validation/projects";

export const GET = withAuth(async (_req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");

  const task = await findTaskInProject(project.id, ctx.params.taskId);
  if (!task) throw new HttpError(404, "Not found");

  return json({ task });
});

export const PATCH = withAuth(async (req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");

  const data = await parseBody(req, updateTaskSchema);
  const assignee = data.assigneeId ? await requireAssignableMember(user.orgId, data.assigneeId) : null;

  const task = await prisma.task.update({
    where: { id: ctx.params.taskId },
    data,
    include: { assignee: { select: personSelect } },
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: data.status === "DONE" ? "task.completed" : "task.updated",
    projectId: project.id,
    data: { taskId: task.id, fields: Object.keys(data) },
  });

  if (assignee && assignee.id !== user.id) {
    await notifyTaskAssigned(task, assignee, user);
  }

  return json({ task });
});

export const DELETE = withAuth(async (_req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");

  const { count } = await prisma.task.deleteMany({
    where: { id: ctx.params.taskId, projectId: project.id },
  });
  if (count === 0) throw new HttpError(404, "Not found");

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "task.updated",
    projectId: project.id,
    data: { taskId: ctx.params.taskId, deleted: true },
  });

  return new Response(null, { status: 204 });
});
