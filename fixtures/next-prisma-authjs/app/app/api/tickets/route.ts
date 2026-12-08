import { NextResponse } from "next/server";
import type { TicketPriority, TicketStatus } from "@prisma/client";
import { prisma } from "@/lib/prisma";
import { getCurrentUser } from "@/lib/session";
import { preflight, withCors } from "@/lib/cors";

const STATUSES: TicketStatus[] = ["OPEN", "PENDING", "RESOLVED", "CLOSED"];
const PRIORITIES: TicketPriority[] = ["LOW", "NORMAL", "HIGH", "URGENT"];

export function OPTIONS(req: Request) {
  return preflight(req);
}

export async function GET(req: Request) {
  const user = await getCurrentUser();
  if (!user) return withCors(req, NextResponse.json({ error: "Unauthorized" }, { status: 401 }));

  const status = new URL(req.url).searchParams.get("status") as TicketStatus | null;

  const tickets = await prisma.ticket.findMany({
    where: {
      orgId: user.orgId,
      ...(status && STATUSES.includes(status) ? { status } : {}),
    },
    orderBy: { createdAt: "desc" },
    take: 100,
    select: {
      id: true,
      subject: true,
      status: true,
      priority: true,
      requesterEmail: true,
      createdAt: true,
      assignee: { select: { id: true, name: true } },
    },
  });

  return withCors(req, NextResponse.json({ tickets }));
}

export async function POST(req: Request) {
  const user = await getCurrentUser();
  if (!user) return withCors(req, NextResponse.json({ error: "Unauthorized" }, { status: 401 }));

  const { subject, body, requesterEmail, priority, projectId } = await req.json().catch(() => ({}));

  if (typeof subject !== "string" || !subject.trim() || typeof body !== "string" || typeof requesterEmail !== "string") {
    return withCors(req, NextResponse.json({ error: "subject, body and requesterEmail are required" }, { status: 400 }));
  }

  if (projectId) {
    const project = await prisma.project.findFirst({ where: { id: String(projectId), orgId: user.orgId } });
    if (!project) return withCors(req, NextResponse.json({ error: "Unknown project" }, { status: 400 }));
  }

  const ticket = await prisma.ticket.create({
    data: {
      subject: subject.trim(),
      body,
      requesterEmail: requesterEmail.trim().toLowerCase(),
      priority: PRIORITIES.includes(priority) ? priority : "NORMAL",
      projectId: projectId ? String(projectId) : null,
      orgId: user.orgId,
    },
  });

  return withCors(req, NextResponse.json({ ticket }, { status: 201 }));
}
