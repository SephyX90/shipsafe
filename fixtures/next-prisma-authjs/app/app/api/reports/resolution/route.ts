import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { getCurrentUser } from "@/lib/session";

type StatusRow = { status: string; count: number; avgHours: number | null };

export async function GET(req: Request) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const params = new URL(req.url).searchParams;
  const days = Math.min(Math.max(Number.parseInt(params.get("days") ?? "30", 10) || 30, 1), 365);
  const since = new Date(Date.now() - days * 24 * 60 * 60 * 1000);
  const project = params.get("project") ?? "";

  const rows = await prisma.$queryRaw<StatusRow[]>`
    SELECT t.status::text AS status,
           COUNT(*)::int AS count,
           AVG(EXTRACT(EPOCH FROM (t."updatedAt" - t."createdAt")) / 3600)::float AS "avgHours"
      FROM "Ticket" t
      LEFT JOIN "Project" p ON p.id = t."projectId"
     WHERE t."orgId" = ${user.orgId}
       AND t."createdAt" >= ${since}
       AND (${project} = '' OR p.key = ${project})
     GROUP BY t.status
     ORDER BY t.status`;

  return NextResponse.json({ days, project: project || null, rows });
}
