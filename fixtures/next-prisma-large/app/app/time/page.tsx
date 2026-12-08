import { redirect } from "next/navigation";
import { TimeEntryForm } from "@/components/time/TimeEntryForm";
import { TimeTable } from "@/components/time/TimeTable";
import { Card } from "@/components/ui/Card";
import { roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { tenantWhere } from "@/lib/db/scope";
import { prisma } from "@/lib/prisma";
import { timeEntrySelect } from "@/lib/validation/time";

const DAY_MS = 24 * 60 * 60 * 1000;

function startOfWeek(now: Date): Date {
  const day = (now.getUTCDay() + 6) % 7;
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - day));
}

export default async function TimePage({ searchParams }: { searchParams: { mine?: string } }) {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/time");

  const weekStart = startOfWeek(new Date());
  const mineOnly = searchParams.mine !== "false";

  const [projects, entries] = await Promise.all([
    prisma.project.findMany({
      where: tenantWhere(user, { archivedAt: null }),
      select: { id: true, name: true },
      orderBy: { name: "asc" },
    }),
    prisma.timeEntry.findMany({
      where: tenantWhere(user, {
        date: { gte: weekStart, lt: new Date(weekStart.getTime() + 7 * DAY_MS) },
        ...(mineOnly ? { userId: user.id } : {}),
      }),
      select: timeEntrySelect,
      orderBy: [{ date: "desc" }, { createdAt: "desc" }],
    }),
  ]);

  const isAdmin = roleAtLeast(user.role, "ADMIN");
  const rows = entries.map((e) => ({
    id: e.id,
    date: e.date.toISOString(),
    minutes: e.minutes,
    note: e.note,
    project: e.project,
    user: e.user,
    canEdit: isAdmin || e.userId === user.id,
  }));

  return (
    <>
      <h1>Time</h1>
      <Card title="Log time">
        <TimeEntryForm projects={projects} defaultDate={new Date().toISOString().slice(0, 10)} />
      </Card>
      <Card
        title={`Week of ${weekStart.toISOString().slice(0, 10)}`}
        actions={<a href={mineOnly ? "/time?mine=false" : "/time"}>{mineOnly ? "Show everyone" : "Show only mine"}</a>}
      >
        <TimeTable entries={rows} />
      </Card>
    </>
  );
}
