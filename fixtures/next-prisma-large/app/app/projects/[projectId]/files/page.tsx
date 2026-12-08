import { notFound, redirect } from "next/navigation";
import { AttachmentList } from "@/components/files/AttachmentList";
import { UploadButton } from "@/components/files/UploadButton";
import { Card } from "@/components/ui/Card";
import { roleAtLeast } from "@/lib/auth/roles";
import { getSessionUser } from "@/lib/auth/session";
import { findProjectForUser } from "@/lib/db/projects";
import { tenantWhere } from "@/lib/db/scope";
import { prisma } from "@/lib/prisma";
import { signedDownloadPath } from "@/lib/tokens";

export default async function ProjectFilesPage({ params }: { params: { projectId: string } }) {
  const user = await getSessionUser();
  if (!user) redirect("/login");

  const project = await findProjectForUser(user, params.projectId);
  if (!project) notFound();

  const [tasks, attachments] = await Promise.all([
    prisma.task.findMany({
      where: { projectId: project.id, archivedAt: null },
      select: { id: true, title: true },
      orderBy: { createdAt: "desc" },
    }),
    prisma.attachment.findMany({
      where: tenantWhere(user, { task: { projectId: project.id } }),
      select: {
        id: true,
        filename: true,
        size: true,
        contentType: true,
        createdAt: true,
        uploadedById: true,
        task: { select: { title: true } },
        uploadedBy: { select: { id: true, name: true } },
      },
      orderBy: { createdAt: "desc" },
      take: 200,
    }),
  ]);

  const isAdmin = roleAtLeast(user.role, "ADMIN");
  const items = attachments.map((a) => ({
    id: a.id,
    filename: a.filename,
    size: a.size,
    contentType: a.contentType,
    createdAt: a.createdAt.toISOString(),
    taskTitle: a.task?.title ?? null,
    uploadedBy: a.uploadedBy,
    downloadPath: signedDownloadPath(a.id, 15 * 60),
    canDelete: isAdmin || a.uploadedById === user.id,
  }));

  return (
    <>
      <h1>{project.name} · Files</h1>
      <Card title="Files" actions={<UploadButton tasks={tasks} />}>
        <AttachmentList attachments={items} />
      </Card>
    </>
  );
}
