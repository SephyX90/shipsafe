import { withAuth } from "@/lib/auth/guards";
import { recordActivity } from "@/lib/activity";
import { requireAssignableMember } from "@/lib/db/tasks";
import { json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { bulkAssignSchema } from "@/lib/validation/projects";

export const POST = withAuth(async (req, _ctx, user) => {
  const { taskIds, assigneeId } = await parseBody(req, bulkAssignSchema);

  const assignee = assigneeId ? await requireAssignableMember(user.orgId, assigneeId) : null;

  const { count } = await prisma.task.updateMany({
    where: { id: { in: taskIds }, project: { orgId: user.orgId } },
    data: { assigneeId: assignee?.id ?? null },
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "task.updated",
    data: { assigned: count, assigneeId: assignee?.id ?? null },
  });

  return json({ updated: count });
});
