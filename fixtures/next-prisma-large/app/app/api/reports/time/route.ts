import { Prisma } from "@prisma/client";
import { withAuth } from "@/lib/auth/guards";
import { json, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { assertReportRange, exclusiveEnd, timeReportQuerySchema } from "@/lib/validation/reports";

type TimeReportRow = {
  key: string;
  label: string | null;
  minutes: number;
  entries: number;
};

const GROUPS = {
  project: {
    columns: Prisma.sql`p."id" AS key, p."name" AS label`,
    join: Prisma.sql`JOIN "Project" p ON p."id" = te."projectId"`,
    group: Prisma.sql`p."id", p."name"`,
  },
  user: {
    columns: Prisma.sql`u."id" AS key, u."name" AS label`,
    join: Prisma.sql`JOIN "User" u ON u."id" = te."userId"`,
    group: Prisma.sql`u."id", u."name"`,
  },
} as const;

export const GET = withAuth(async (req, _ctx, user) => {
  const { from, to, groupBy, sort, dir } = parseQuery(req, timeReportQuerySchema);
  assertReportRange(from, to);
  const group = GROUPS[groupBy];

  const rows = await prisma.$queryRaw<TimeReportRow[]>`
    SELECT ${group.columns},
           SUM(te."minutes")::int AS minutes,
           COUNT(*)::int AS entries
    FROM "TimeEntry" te
    ${group.join}
    WHERE te."orgId" = ${user.orgId}
      AND te."date" >= ${from}
      AND te."date" < ${exclusiveEnd(to)}
    GROUP BY ${group.group}
    ORDER BY ${Prisma.raw(sort)} ${Prisma.raw(dir)}
    LIMIT 500
  `;

  const totalMinutes = rows.reduce((sum, row) => sum + row.minutes, 0);
  return json({ groupBy, rows, totalMinutes });
});
