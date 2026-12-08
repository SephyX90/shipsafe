import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { getCurrentUser } from "@/lib/session";

type Params = { params: { id: string } };

export async function POST(req: Request, { params }: Params) {
  const user = await getCurrentUser();
  if (!user) return NextResponse.json({ error: "Unauthorized" }, { status: 401 });

  const { body } = await req.json().catch(() => ({}));
  if (typeof body !== "string" || !body.trim()) {
    return NextResponse.json({ error: "Comment cannot be empty" }, { status: 400 });
  }

  const ticket = await prisma.ticket.findFirst({
    where: { id: params.id, orgId: user.orgId },
    select: { id: true },
  });
  if (!ticket) return NextResponse.json({ error: "Not found" }, { status: 404 });

  const comment = await prisma.comment.create({
    data: { body: body.trim(), ticketId: ticket.id, authorId: user.id },
  });

  return NextResponse.json({ comment }, { status: 201 });
}
