import { prisma } from "@/lib/prisma";

export type DashboardSummary = {
  activeProjects: number;
  openTasks: number;
  overdueTasks: number;
  completedThisWeek: number;
  minutesThisWeek: number;
  generatedAt: string;
};

export type WorkloadRow = {
  assignee: { id: string; name: string | null } | null;
  openTasks: number;
  overdueTasks: number;
};

function startOfWeek(now: Date): Date {
  const day = now.getUTCDay();
  const diff = (day + 6) % 7;
  const start = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  start.setUTCDate(start.getUTCDate() - diff);
  return start;
}

export async function computeSummary(orgId: string): Promise<DashboardSummary> {
  const now = new Date();
  const weekStart = startOfWeek(now);
  const liveTask = { archivedAt: null, project: { orgId, archivedAt: null } };

  const [activeProjects, openTasks, overdueTasks, completedThisWeek, minutes] = await Promise.all([
    prisma.project.count({ where: { orgId, archivedAt: null } }),
    prisma.task.count({ where: { ...liveTask, status: { not: "DONE" } } }),
    prisma.task.count({ where: { ...liveTask, status: { not: "DONE" }, dueDate: { lt: now } } }),
    prisma.task.count({ where: { ...liveTask, status: "DONE", updatedAt: { gte: weekStart } } }),
    prisma.timeEntry.aggregate({ where: { orgId, date: { gte: weekStart } }, _sum: { minutes: true } }),
  ]);

  return {
    activeProjects,
    openTasks,
    overdueTasks,
    completedThisWeek,
    minutesThisWeek: minutes._sum.minutes ?? 0,
    generatedAt: now.toISOString(),
  };
}

export async function computeWorkload(orgId: string): Promise<WorkloadRow[]> {
  const now = new Date();
  const where = {
    archivedAt: null,
    status: { not: "DONE" as const },
    project: { orgId, archivedAt: null },
  };

  const [open, overdue] = await Promise.all([
    prisma.task.groupBy({ by: ["assigneeId"], where, _count: { _all: true } }),
    prisma.task.groupBy({ by: ["assigneeId"], where: { ...where, dueDate: { lt: now } }, _count: { _all: true } }),
  ]);

  const assigneeIds = open.map((row) => row.assigneeId).filter((id): id is string => id !== null);
  const people = await prisma.user.findMany({
    where: { id: { in: assigneeIds }, memberships: { some: { orgId } } },
    select: { id: true, name: true },
  });
  const byId = new Map(people.map((person) => [person.id, person]));
  const overdueById = new Map(overdue.map((row) => [row.assigneeId, row._count._all]));

  return open
    .map((row) => ({
      assignee: row.assigneeId ? byId.get(row.assigneeId) ?? null : null,
      openTasks: row._count._all,
      overdueTasks: overdueById.get(row.assigneeId) ?? 0,
    }))
    .sort((a, b) => b.openTasks - a.openTasks);
}
