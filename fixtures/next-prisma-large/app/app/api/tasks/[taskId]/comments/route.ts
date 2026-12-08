import { withAuth } from "@/lib/auth/guards";
import { recordActivity } from "@/lib/activity";
import { findTaskForUser } from "@/lib/db/projects";
import { personSelect } from "@/lib/db/tasks";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { commentBodySchema } from "@/lib/validation/projects";

export const GET = withAuth(async (_req, ctx, user) => {
  const task = await findTaskForUser(user, ctx.params.taskId);
  if (!task) throw new HttpError(404, "Not found");

  const comments = await prisma.comment.findMany({
    where: { taskId: task.id },
    select: { id: true, body: true, createdAt: true, author: { select: personSelect } },
    orderBy: { createdAt: "asc" },
  });

  return json({ comments });
});

export const POST = withAuth(async (req, ctx, user) => {
  const task = await findTaskForUser(user, ctx.params.taskId);
  if (!task) throw new HttpError(404, "Not found");

  const { body } = await parseBody(req, commentBodySchema);

  const comment = await prisma.comment.create({
    data: { taskId: task.id, authorId: user.id, body },
    select: { id: true, body: true, createdAt: true, author: { select: personSelect } },
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "comment.created",
    projectId: task.projectId,
    data: { taskId: task.id, commentId: comment.id },
  });

  return json({ comment }, { status: 201 });
});
