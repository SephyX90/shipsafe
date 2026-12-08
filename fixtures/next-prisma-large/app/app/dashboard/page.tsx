import Link from "next/link";
import { redirect } from "next/navigation";
import { AnnouncementBanner } from "@/components/AnnouncementBanner";
import { SummaryCards } from "@/components/dashboard/SummaryCards";
import { WorkloadChart } from "@/components/dashboard/WorkloadChart";
import { Card } from "@/components/ui/Card";
import { TaskStatusBadge } from "@/components/projects/TaskStatusBadge";
import { getSessionUser } from "@/lib/auth/session";
import { prisma } from "@/lib/prisma";

export default async function DashboardPage() {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/dashboard");

  const myTasks = await prisma.task.findMany({
    where: {
      assigneeId: user.id,
      archivedAt: null,
      status: { not: "DONE" },
      project: { orgId: user.orgId, archivedAt: null },
    },
    select: {
      id: true,
      title: true,
      status: true,
      dueDate: true,
      project: { select: { id: true, name: true } },
    },
    orderBy: [{ dueDate: "asc" }, { createdAt: "asc" }],
    take: 10,
  });

  return (
    <>
      <AnnouncementBanner />
      <h1>Hi{user.name ? `, ${user.name}` : ""}</h1>
      <SummaryCards />
      <div className="grid">
        <Card title="Assigned to you">
          {myTasks.length === 0 ? (
            <p className="muted">Nothing assigned to you right now.</p>
          ) : (
            <ul className="task-list">
              {myTasks.map((task) => (
                <li key={task.id}>
                  <Link href={`/projects/${task.project.id}/tasks/${task.id}`}>{task.title}</Link>{" "}
                  <span className="muted">{task.project.name}</span> <TaskStatusBadge status={task.status} />
                  {task.dueDate && (
                    <span className="muted"> · due {task.dueDate.toISOString().slice(0, 10)}</span>
                  )}
                </li>
              ))}
            </ul>
          )}
        </Card>
        <WorkloadChart />
      </div>
    </>
  );
}
