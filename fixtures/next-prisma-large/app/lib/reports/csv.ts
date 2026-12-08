import type { SessionUser } from "@/lib/auth/session";
import { tenantWhere } from "@/lib/db/scope";
import { prisma } from "@/lib/prisma";

export const EXPORT_KINDS = ["time", "tasks"] as const;
export type ExportKind = (typeof EXPORT_KINDS)[number];

const MAX_ROWS = 50_000;

/** Quotes a cell and stops spreadsheet apps from treating it as a formula. */
function cell(value: unknown): string {
  let text = value === null || value === undefined ? "" : value instanceof Date ? value.toISOString() : String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

function toCsv(header: string[], rows: unknown[][]): string {
  return [header, ...rows].map((row) => row.map(cell).join(",")).join("\r\n") + "\r\n";
}

export async function buildExportCsv(user: SessionUser, kind: ExportKind): Promise<string> {
  if (kind === "time") {
    const entries = await prisma.timeEntry.findMany({
      where: tenantWhere(user, {}),
      select: {
        date: true,
        minutes: true,
        note: true,
        project: { select: { name: true } },
        user: { select: { name: true } },
      },
      orderBy: { date: "asc" },
      take: MAX_ROWS,
    });
    return toCsv(
      ["Date", "Project", "Person", "Minutes", "Note"],
      entries.map((e) => [e.date.toISOString().slice(0, 10), e.project.name, e.user.name, e.minutes, e.note]),
    );
  }

  const tasks = await prisma.task.findMany({
    where: { project: { orgId: user.orgId } },
    select: {
      title: true,
      status: true,
      dueDate: true,
      createdAt: true,
      project: { select: { name: true } },
      assignee: { select: { name: true } },
    },
    orderBy: { createdAt: "asc" },
    take: MAX_ROWS,
  });
  return toCsv(
    ["Project", "Task", "Status", "Assignee", "Due", "Created"],
    tasks.map((t) => [t.project.name, t.title, t.status, t.assignee?.name, t.dueDate, t.createdAt]),
  );
}
