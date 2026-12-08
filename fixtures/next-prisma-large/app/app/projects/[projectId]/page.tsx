import { notFound, redirect } from "next/navigation";
import { ActivityFeed } from "@/components/projects/ActivityFeed";
import { ProjectHeader } from "@/components/projects/ProjectHeader";
import { ShareLinkPanel } from "@/components/projects/ShareLinkPanel";
import { TaskBoard } from "@/components/projects/TaskBoard";
import { TaskForm } from "@/components/projects/TaskForm";
import { Card } from "@/components/ui/Card";
import { roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { findProjectForUser } from "@/lib/db/projects";
import { tenantWhere } from "@/lib/db/scope";
import { listTasksForProject, listWorkspaceMembers } from "@/lib/db/tasks";
import { prisma } from "@/lib/prisma";

type PageProps = { params: { projectId: string } };

export default async function ProjectPage({ params }: PageProps) {
  const user = await getSessionUser();
  if (!user) redirect("/login");

  const project = await findProjectForUser(user, params.projectId);
  if (!project) notFound();

  const [tasks, members, client] = await Promise.all([
    listTasksForProject(project.id),
    listWorkspaceMembers(user.orgId),
    project.clientId
      ? prisma.client.findFirst({ where: tenantWhere(user, { id: project.clientId }), select: { name: true } })
      : null,
  ]);

  const boardTasks = tasks.map((task) => ({
    id: task.id,
    projectId: task.projectId,
    title: task.title,
    status: task.status,
    dueDate: task.dueDate?.toISOString() ?? null,
    assignee: task.assignee,
    commentCount: task._count.comments,
    attachmentCount: task._count.attachments,
  }));

  return (
    <>
      <ProjectHeader
        project={{
          id: project.id,
          name: project.name,
          description: project.description,
          clientName: client?.name ?? null,
        }}
      />
      <TaskBoard tasks={boardTasks} members={members} />
      <div className="grid">
        {!project.archivedAt && (
          <Card title="Add a task">
            <TaskForm projectId={project.id} members={members} />
          </Card>
        )}
        <ShareLinkPanel projectId={project.id} canManage={roleAtLeast(user.role, "ADMIN")} />
        <ActivityFeed projectId={project.id} />
      </div>
    </>
  );
}
