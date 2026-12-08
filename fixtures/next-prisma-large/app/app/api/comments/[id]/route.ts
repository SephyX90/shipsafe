import { withAuth } from "@/lib/auth/guards";
import { recordActivity } from "@/lib/activity";
import { roleAtLeast } from "@/lib/auth/roles";
import { requireSameOrg } from "@/lib/db/scope";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { commentBodySchema } from "@/lib/validation/projects";

async function loadComment(id: string) {
  return prisma.comment.findUnique({
    where: { id },
    include: {
      task: { include: { project: true } },
      author: { select: { id: true, name: true } },
    },
  });
}

export const GET = withAuth(async (_req, ctx, user) => {
  const comment = await prisma.comment.findUnique({
    where: { id: ctx.params.id },
    include: {
      task: { include: { project: true } },
      author: { select: { id: true, name: true } },
    },
  });
  if (!comment) throw new HttpError(404, "Not found");
  requireSameOrg(comment.task.project.orgId, user);

  return json({
    comment: {
      id: comment.id,
      body: comment.body,
      createdAt: comment.createdAt,
      author: comment.author,
      task: { id: comment.task.id, title: comment.task.title, projectId: comment.task.projectId },
    },
  });
});

export const PATCH = withAuth(async (req, ctx, user) => {
  const comment = await loadComment(ctx.params.id);
  if (!comment) throw new HttpError(404, "Not found");
  requireSameOrg(comment.task.project.orgId, user);
  if (comment.authorId !== user.id) {
    throw new HttpError(403, "You can only edit your own comments");
  }

  const { body } = await parseBody(req, commentBodySchema);
  const updated = await prisma.comment.update({
    where: { id: comment.id },
    data: { body },
    select: { id: true, body: true, createdAt: true, author: { select: { id: true, name: true } } },
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "task.updated",
    projectId: comment.task.projectId,
    data: { taskId: comment.taskId, commentId: comment.id, edited: true },
  });

  return json({ comment: updated });
});

export const DELETE = withAuth(async (_req, ctx, user) => {
  const comment = await loadComment(ctx.params.id);
  if (!comment) throw new HttpError(404, "Not found");
  requireSameOrg(comment.task.project.orgId, user);
  if (comment.authorId !== user.id && !roleAtLeast(user.role, "ADMIN")) {
    throw new HttpError(403, "You can only delete your own comments");
  }

  await prisma.comment.delete({ where: { id: comment.id } });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "task.updated",
    projectId: comment.task.projectId,
    data: { taskId: comment.taskId, commentId: comment.id, deleted: true },
  });

  return new Response(null, { status: 204 });
});
