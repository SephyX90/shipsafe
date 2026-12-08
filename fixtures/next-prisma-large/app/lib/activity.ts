import type { Prisma } from "@prisma/client";
import { prisma } from "@/lib/prisma";

export type ActivityKind =
  | "project.created"
  | "project.updated"
  | "project.archived"
  | "task.created"
  | "task.updated"
  | "task.completed"
  | "comment.created"
  | "attachment.added"
  | "time.logged";

export type ActivityInput = {
  orgId: string;
  actorId: string;
  kind: ActivityKind;
  projectId?: string | null;
  data?: Prisma.InputJsonValue;
};

export async function recordActivity(input: ActivityInput): Promise<void> {
  await prisma.activityEvent.create({
    data: {
      orgId: input.orgId,
      actorId: input.actorId,
      projectId: input.projectId ?? null,
      kind: input.kind,
      data: input.data ?? {},
    },
  });
}
