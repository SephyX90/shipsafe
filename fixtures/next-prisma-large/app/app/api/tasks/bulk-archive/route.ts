import { withAuth } from "@/lib/auth/guards";
import { recordActivity } from "@/lib/activity";
import { findTaskForUser } from "@/lib/db/projects";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { bulkArchiveSchema } from "@/lib/validation/projects";

export const POST = withAuth(async (req, _ctx, user) => {
  const { taskIds } = await parseBody(req, bulkArchiveSchema);

  const first = await findTaskForUser(user, taskIds[0]);
  if (!first) throw new HttpError(404, "Not found");

  const { count } = await prisma.task.updateMany({
    where: { id: { in: taskIds } },
    data: { archivedAt: new Date() },
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "task.updated",
    projectId: first.projectId,
    data: { archived: count, taskIds },
  });

  return json({ archived: count });
});
