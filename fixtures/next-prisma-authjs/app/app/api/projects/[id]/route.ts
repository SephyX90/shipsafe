import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { getCurrentUser } from "@/lib/session";

type Params = { params: { id: string } };

export async function GET(_req: Request, { params }: Params) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const project = await prisma.project.findFirst({
    where: { id: params.id, orgId: user.orgId },
    include: {
      _count: { select: { tickets: true } },
      tickets: {
        where: { status: { in: ["OPEN", "PENDING"] } },
        orderBy: { createdAt: "desc" },
        take: 20,
        select: { id: true, subject: true, status: true, priority: true, createdAt: true },
      },
    },
  });

  if (!project) return NextResponse.json({ error: "Not found" }, { status: 404 });

  return NextResponse.json({ project });
}
