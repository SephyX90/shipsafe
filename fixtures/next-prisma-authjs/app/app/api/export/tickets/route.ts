import { prisma } from "@/lib/prisma";

function csvCell(value: unknown) {
  const text = value instanceof Date ? value.toISOString() : String(value ?? "");
  return `"${text.replace(/"/g, '""')}"`;
}

export async function GET(req: Request) {
  const orgId = new URL(req.url).searchParams.get("orgId");
  if (!orgId) return new Response("orgId is required", { status: 400 });

  const tickets = await prisma.ticket.findMany({
    where: { orgId },
    orderBy: { createdAt: "asc" },
    include: { assignee: { select: { email: true } } },
  });

  const header = ["id", "subject", "status", "priority", "requester", "assignee", "created"];
  const rows = tickets.map((t) =>
    [t.id, t.subject, t.status, t.priority, t.requesterEmail, t.assignee?.email, t.createdAt].map(csvCell).join(","),
  );

  return new Response([header.join(","), ...rows].join("\n"), {
    headers: {
      "Content-Type": "text/csv; charset=utf-8",
      "Content-Disposition": 'attachment; filename="tickets.csv"',
    },
  });
}
