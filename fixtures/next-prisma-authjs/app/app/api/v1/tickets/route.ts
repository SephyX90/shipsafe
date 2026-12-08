import { NextResponse } from "next/server";
import { prisma } from "@/lib/prisma";
import { getApiCaller } from "@/lib/api-token";

export async function GET(req: Request) {
  const caller = await getApiCaller(req);
  if (!caller) return NextResponse.json({ error: "Invalid API token" }, { status: 401 });

  const tickets = await prisma.ticket.findMany({
    where: { orgId: caller.orgId },
    orderBy: { createdAt: "desc" },
    take: 50,
    select: { id: true, subject: true, status: true, priority: true, requesterEmail: true, createdAt: true },
  });

  return NextResponse.json({ data: tickets });
}

export async function POST(req: Request) {
  const caller = await getApiCaller(req);
  if (!caller) return NextResponse.json({ error: "Invalid API token" }, { status: 401 });

  const { subject, body, requesterEmail } = await req.json().catch(() => ({}));
  if (typeof subject !== "string" || typeof body !== "string" || typeof requesterEmail !== "string") {
    return NextResponse.json({ error: "subject, body and requesterEmail are required" }, { status: 422 });
  }

  const ticket = await prisma.ticket.create({
    data: {
      subject: subject.trim(),
      body,
      requesterEmail: requesterEmail.trim().toLowerCase(),
      orgId: caller.orgId,
    },
    select: { id: true, subject: true, status: true, createdAt: true },
  });

  return NextResponse.json({ data: ticket }, { status: 201 });
}
