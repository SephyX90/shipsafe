import { withCron } from "@/lib/auth/guards";
import { json } from "@/lib/http";
import { sendMail } from "@/lib/mail";
import { prisma } from "@/lib/prisma";
import { appUrl } from "@/lib/urls";

const LOOKAHEAD_DAYS = 7;

export const POST = withCron(async () => {
  const now = new Date();
  const horizon = new Date(now.getTime() + LOOKAHEAD_DAYS * 24 * 60 * 60 * 1000);

  const tasks = await prisma.task.findMany({
    where: {
      status: { not: "DONE" },
      archivedAt: null,
      assigneeId: { not: null },
      dueDate: { lte: horizon },
      project: { archivedAt: null },
    },
    select: {
      id: true,
      title: true,
      dueDate: true,
      projectId: true,
      project: { select: { name: true, orgId: true, org: { select: { name: true } } } },
      assignee: { select: { id: true, email: true, name: true } },
    },
    orderBy: { dueDate: "asc" },
    take: 5000,
  });

  const byPerson = new Map<string, { email: string; name: string | null; lines: string[] }>();
  for (const task of tasks) {
    if (!task.assignee || !task.dueDate) continue;

    const key = `${task.assignee.id}:${task.project.orgId}`;
    let entry = byPerson.get(key);
    if (!entry) {
      entry = { email: task.assignee.email, name: task.assignee.name, lines: [] };
      byPerson.set(key, entry);
    }
    const overdue = task.dueDate < now ? " (overdue)" : "";
    entry.lines.push(
      `- ${task.title} [${task.project.org.name} / ${task.project.name}] due ${task.dueDate
        .toISOString()
        .slice(0, 10)}${overdue}\n  ${appUrl(`/projects/${task.projectId}?task=${task.id}`)}`,
    );
  }

  if (byPerson.size === 0) return json({ sent: 0 });

  // Only remind people who are still members of the task's workspace.
  const memberships = await prisma.membership.findMany({
    where: {
      OR: [...byPerson.keys()].map((key) => {
        const [userId, orgId] = key.split(":");
        return { userId, orgId };
      }),
    },
    select: { userId: true, orgId: true },
  });
  const active = new Set(memberships.map((m) => `${m.userId}:${m.orgId}`));

  let sent = 0;
  for (const [key, person] of byPerson) {
    if (!active.has(key)) continue;
    await sendMail({
      to: person.email,
      subject: `Your Cadence week: ${person.lines.length} task${person.lines.length === 1 ? "" : "s"} due`,
      text: [person.name ? `Hi ${person.name},` : "Hi,", "", "Here is what is coming up:", "", ...person.lines].join(
        "\n",
      ),
    });
    sent += 1;
  }

  return json({ sent });
});
