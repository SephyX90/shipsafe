import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/prisma";

export type AuditActor = { id: string; orgId: string };

export async function recordAudit(
  user: AuditActor,
  action: string,
  target?: string,
  meta?: Prisma.InputJsonValue,
): Promise<void> {
  await prisma.auditLog.create({
    data: {
      orgId: user.orgId,
      actorId: user.id,
      action,
      target,
      meta,
    },
  });
}
