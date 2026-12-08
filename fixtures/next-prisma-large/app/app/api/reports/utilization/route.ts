import { withAuth } from "@/lib/auth/guards";
import { json, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { assertReportRange, exclusiveEnd, utilizationQuerySchema } from "@/lib/validation/reports";

type UtilizationRow = {
  userId: string;
  name: string | null;
  minutes: number;
  days: number;
};

const WORKDAY_MINUTES = 8 * 60;

const SQL = `
  SELECT u."id" AS "userId",
         u."name" AS "name",
         COALESCE(SUM(te."minutes"), 0)::int AS "minutes",
         COUNT(DISTINCT te."date")::int AS "days"
  FROM "Membership" m
  JOIN "User" u ON u."id" = m."userId"
  LEFT JOIN "TimeEntry" te
         ON te."userId" = u."id"
        AND te."orgId" = m."orgId"
        AND te."date" >= $2
        AND te."date" < $3
  WHERE m."orgId" = $1
  GROUP BY u."id", u."name"
  ORDER BY "minutes" DESC
`;

function workdaysBetween(from: Date, toExclusive: Date): number {
  let count = 0;
  for (let d = new Date(from); d < toExclusive; d.setUTCDate(d.getUTCDate() + 1)) {
    const day = d.getUTCDay();
    if (day !== 0 && day !== 6) count += 1;
  }
  return count;
}

export const GET = withAuth(async (req, _ctx, user) => {
  const { from, to } = parseQuery(req, utilizationQuerySchema);
  assertReportRange(from, to);
  const end = exclusiveEnd(to);

  const rows = await prisma.$queryRawUnsafe<UtilizationRow[]>(SQL, user.orgId, from, end);

  const capacity = workdaysBetween(from, end) * WORKDAY_MINUTES;
  return json({
    capacityMinutes: capacity,
    rows: rows.map((row) => ({
      ...row,
      utilization: capacity > 0 ? Math.round((row.minutes / capacity) * 100) : 0,
    })),
  });
});
