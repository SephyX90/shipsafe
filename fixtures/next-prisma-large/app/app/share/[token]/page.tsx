import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { TaskStatusBadge } from "@/components/projects/TaskStatusBadge";
import { Card } from "@/components/ui/Card";
import { findActiveShareLink, loadSharedProject } from "@/lib/db/tasks";

type PageProps = { params: { token: string } };

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Shared project · Cadence",
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

export default async function SharedProjectPage({ params }: PageProps) {
  const link = await findActiveShareLink(params.token);
  if (!link) notFound();

  const project = await loadSharedProject(link.projectId, link.orgId);
  if (!project) notFound();

  return (
    <>
      <header className="page-header">
        <div>
          <p className="muted">Shared with you</p>
          <h1>{project.name}</h1>
          {project.description && <p className="description">{project.description}</p>}
        </div>
      </header>

      <Card title={`Tasks (${project.tasks.length})`}>
        {project.tasks.length === 0 ? (
          <p className="muted">No tasks yet.</p>
        ) : (
          <ul className="task-list">
            {project.tasks.map((task) => (
              <li key={task.id}>
                <span>{task.title}</span> <TaskStatusBadge status={task.status} />
                {task.dueDate && <span className="muted"> · due {task.dueDate.toISOString().slice(0, 10)}</span>}
                {task.attachments.length > 0 && (
                  <ul className="attachments">
                    {task.attachments.map((file) => (
                      <li key={file.id}>
                        <a href={`/api/share/${params.token}/attachments/${file.id}`}>{file.filename}</a>
                      </li>
                    ))}
                  </ul>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </>
  );
}
