import { prisma } from "@/lib/prisma";
import type { SessionUser } from "@/lib/auth/session";
import { tenantWhere } from "./scope";

export async function findProjectForUser(user: SessionUser, projectId: string) {
  return prisma.project.findFirst({
    where: tenantWhere(user, { id: projectId }),
  });
}

export async function findTaskForUser(user: SessionUser, taskId: string) {
  return prisma.task.findFirst({
    where: { id: taskId, project: { orgId: user.orgId } },
    include: { project: true },
  });
}
