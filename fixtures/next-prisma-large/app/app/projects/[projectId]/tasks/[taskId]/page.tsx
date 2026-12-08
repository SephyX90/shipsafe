import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { CommentForm } from "@/components/comments/CommentForm";
import { CommentList } from "@/components/comments/CommentList";
import { TaskForm } from "@/components/projects/TaskForm";
import { TaskStatusBadge } from "@/components/projects/TaskStatusBadge";
import { Card } from "@/components/ui/Card";
import { roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { findProjectForUser } from "@/lib/db/projects";
import { findTaskInProject, listWorkspaceMembers, personSelect } from "@/lib/db/tasks";
import { prisma } from "@/lib/prisma";
import { signedDownloadPath } from "@/lib/tokens";

type PageProps = { params: { projectId: string; taskId: string } };

function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export default async function TaskPage({ params }: PageProps) {
  const user = await getSessionUser();
  if (!user) redirect("/login");

  const project = await findProjectForUser(user, params.projectId);
  if (!project) notFound();

  const task = await findTaskInProject(project.id, params.taskId);
  if (!task) notFound();

  const [comments, members] = await Promise.all([
    prisma.comment.findMany({
      where: { taskId: task.id },
      select: { id: true, body: true, createdAt: true, author: { select: personSelect } },
      orderBy: { createdAt: "asc" },
    }),
    listWorkspaceMembers(user.orgId),
  ]);

  return (
    <>
      <p>
        <Link href={`/projects/${project.id}`}>← {project.name}</Link>
      </p>
      <header className="page-header">
        <h1>{task.title}</h1>
        <TaskStatusBadge status={task.status} />
      </header>
      {task.description && <p className="description">{task.description}</p>}

      <div className="grid">
        <Card title="Details">
          <TaskForm
            projectId={project.id}
            members={members}
            task={{
              id: task.id,
              title: task.title,
              description: task.description,
              status: task.status,
              assigneeId: task.assigneeId,
              dueDate: task.dueDate?.toISOString() ?? null,
            }}
          />
        </Card>

        <Card title="Files">
          {task.attachments.length === 0 ? (
            <p className="muted">No files attached.</p>
          ) : (
            <ul>
              {task.attachments.map((file) => (
                <li key={file.id}>
                  <a href={signedDownloadPath(file.id)}>{file.filename}</a>{" "}
                  <span className="muted">{formatSize(file.size)}</span>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card title="Comments">
        <CommentList
          comments={comments.map((comment) => ({ ...comment, createdAt: comment.createdAt.toISOString() }))}
          currentUserId={user.id}
          canModerate={roleAtLeast(user.role, "ADMIN")}
        />
        <CommentForm taskId={task.id} />
      </Card>
    </>
  );
}
