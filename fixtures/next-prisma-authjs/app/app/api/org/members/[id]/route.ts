import { NextResponse } from "next/server";
import type { Role } from "@prisma/client";
import { prisma } from "@/lib/prisma";
import { getCurrentUser } from "@/lib/session";

const ROLES: Role[] = ["OWNER", "ADMIN", "AGENT"];

type Params = { params: { id: string } };

export async function PATCH(req: Request, { params }: Params) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { role } = await req.json().catch(() => ({}));
  if (!ROLES.includes(role)) {
    return NextResponse.json({ error: "Unknown role" }, { status: 400 });
  }

  const result = await prisma.user.updateMany({
    where: { id: params.id, orgId: user.orgId },
    data: { role },
  });

  if (result.count === 0) return NextResponse.json({ error: "Not found" }, { status: 404 });

  return NextResponse.json({ ok: true });
}
