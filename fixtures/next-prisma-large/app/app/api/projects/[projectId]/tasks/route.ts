import { withAuth } from "@/lib/auth/guards";
import { recordActivity } from "@/lib/activity";
import { findProjectForUser } from "@/lib/db/projects";
import { listTasksForProject, personSelect, requireAssignableMember } from "@/lib/db/tasks";
import { HttpError, json, parseBody, parseQuery } from "@/lib/http";
import { notifyTaskAssigned } from "@/lib/notifications";
import { prisma } from "@/lib/prisma";
import { createTaskSchema, taskListQuerySchema } from "@/lib/validation/projects";

export const GET = withAuth(async (req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");

  const query = parseQuery(req, taskListQuerySchema);
  const tasks = await listTasksForProject(project.id, {
    status: query.status,
    includeArchived: query.archived === "1",
  });

  return json({ tasks });
});

export const POST = withAuth(async (req, ctx, user) => {
  const project = await findProjectForUser(user, ctx.params.projectId);
  if (!project) throw new HttpError(404, "Not found");
  if (project.archivedAt) throw new HttpError(409, "This project is archived");

  const input = await parseBody(req, createTaskSchema);
  const assignee = input.assigneeId ? await requireAssignableMember(user.orgId, input.assigneeId) : null;

  const task = await prisma.task.create({
    data: {
      projectId: project.id,
      title: input.title,
      description: input.description ?? null,
      status: input.status ?? "OPEN",
      assigneeId: assignee?.id ?? null,
      dueDate: input.dueDate ?? null,
    },
    include: { assignee: { select: personSelect } },
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "task.created",
    projectId: project.id,
    data: { taskId: task.id, title: task.title },
  });

  if (assignee && assignee.id !== user.id) {
    await notifyTaskAssigned(task, assignee, user);
  }

  return json({ task }, { status: 201 });
});
