import { Prisma } from "@prisma/client";
import { withAuth } from "@/lib/auth/guards";
import { json, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { projectReportQuerySchema } from "@/lib/validation/reports";

type ProjectReportRow = {
  id: string;
  name: string;
  archived: boolean;
  minutes: number;
  task_count: number;
  open_tasks: number;
};

const SORT_COLUMNS: Record<string, string> = {
  name: 'p."name"',
  hours: "minutes",
  tasks: "task_count",
  open: "open_tasks",
};

export const GET = withAuth(async (req, _ctx, user) => {
  const { sort, dir, includeArchived } = parseQuery(req, projectReportQuerySchema);

  const column = Object.prototype.hasOwnProperty.call(SORT_COLUMNS, sort)
    ? SORT_COLUMNS[sort]
    : SORT_COLUMNS.name;
  const direction = dir === "asc" ? "ASC" : "DESC";
  const archivedFilter =
    includeArchived === "true" ? Prisma.empty : Prisma.sql`AND p."archivedAt" IS NULL`;

  const rows = await prisma.$queryRaw<ProjectReportRow[]>`
    SELECT p."id",
           p."name",
           (p."archivedAt" IS NOT NULL) AS archived,
           COALESCE((SELECT SUM(te."minutes") FROM "TimeEntry" te WHERE te."projectId" = p."id"), 0)::int AS minutes,
           (SELECT COUNT(*) FROM "Task" t WHERE t."projectId" = p."id")::int AS task_count,
           (SELECT COUNT(*) FROM "Task" t WHERE t."projectId" = p."id" AND t."status" <> 'DONE')::int AS open_tasks
    FROM "Project" p
    WHERE p."orgId" = ${user.orgId}
    ${archivedFilter}
    ORDER BY ${Prisma.raw(column)} ${Prisma.raw(direction)}
    LIMIT 500
  `;

  return json({ rows });
});
