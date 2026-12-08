import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { getCurrentUser } from "@/lib/session";

type SearchRow = {
  id: string;
  subject: string;
  status: string;
  createdAt: Date;
};

export async function GET(req: Request) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const q = (new URL(req.url).searchParams.get("q") ?? "").trim();
  if (!q) return NextResponse.json({ results: [] });

  const results = await prisma.$queryRawUnsafe<SearchRow[]>(
    `SELECT id, subject, status, "createdAt"
       FROM "Ticket"
      WHERE "orgId" = $1
        AND (subject ILIKE '%${q}%' OR body ILIKE '%${q}%')
      ORDER BY "createdAt" DESC
      LIMIT 50`,
    user.orgId,
  );

  return NextResponse.json({ results });
}
