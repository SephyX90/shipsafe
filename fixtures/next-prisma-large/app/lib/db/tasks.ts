import type { Prisma, TaskStatus } from "@prisma/client";
import { prisma } from "@/lib/prisma";
import { HttpError } from "@/lib/http";
import { sha256 } from "@/lib/tokens";

export const personSelect = { id: true, name: true } satisfies Prisma.UserSelect;

export const taskListSelect = {
  id: true,
  projectId: true,
  title: true,
  status: true,
  dueDate: true,
  archivedAt: true,
  createdAt: true,
  updatedAt: true,
  assignee: { select: personSelect },
  _count: { select: { comments: true, attachments: true } },
} satisfies Prisma.TaskSelect;

export type TaskListItem = Prisma.TaskGetPayload<{ select: typeof taskListSelect }>;

type ListOptions = {
  status?: TaskStatus;
  includeArchived?: boolean;
};

/** Tasks of a project the caller has already been checked against. */
export async function listTasksForProject(projectId: string, options: ListOptions = {}): Promise<TaskListItem[]> {
  return prisma.task.findMany({
    where: {
      projectId,
      ...(options.status ? { status: options.status } : {}),
      ...(options.includeArchived ? {} : { archivedAt: null }),
    },
    select: taskListSelect,
    orderBy: [{ status: "asc" }, { dueDate: "asc" }, { createdAt: "asc" }],
  });
}

export async function findTaskInProject(projectId: string, taskId: string) {
  return prisma.task.findFirst({
    where: { id: taskId, projectId },
    include: {
      assignee: { select: personSelect },
      attachments: {
        select: { id: true, filename: true, size: true, contentType: true, createdAt: true },
        orderBy: { createdAt: "asc" },
      },
    },
  });
}

/** Loads a member of the workspace who can be assigned work, or throws a 400. */
export async function requireAssignableMember(orgId: string, userId: string) {
  const membership = await prisma.membership.findUnique({
    where: { userId_orgId: { userId, orgId } },
    select: { user: { select: { id: true, name: true, email: true } } },
  });
  if (!membership) {
    throw new HttpError(400, "The assignee is not a member of this workspace");
  }
  return membership.user;
}

export async function listWorkspaceMembers(orgId: string) {
  const memberships = await prisma.membership.findMany({
    where: { orgId },
    select: { user: { select: personSelect } },
    orderBy: { createdAt: "asc" },
  });
  return memberships.map((m) => m.user);
}

/** Resolves a raw share token to its link, ignoring expired links. */
export async function findActiveShareLink(token: string) {
  if (!/^[a-f0-9]{64}$/.test(token)) return null;

  const link = await prisma.shareLink.findUnique({
    where: { tokenHash: sha256(token) },
    select: { id: true, orgId: true, projectId: true, expiresAt: true },
  });
  if (!link) return null;
  if (link.expiresAt && link.expiresAt <= new Date()) return null;
  return link;
}

/** The read-only project view shown to people holding a share link. */
export async function loadSharedProject(projectId: string, orgId: string) {
  return prisma.project.findFirst({
    where: { id: projectId, orgId, archivedAt: null },
    select: {
      name: true,
      description: true,
      tasks: {
        where: { archivedAt: null },
        select: {
          id: true,
          title: true,
          status: true,
          dueDate: true,
          attachments: { select: { id: true, filename: true, size: true } },
        },
        orderBy: [{ status: "asc" }, { dueDate: "asc" }, { createdAt: "asc" }],
      },
    },
  });
}
