import { redirect } from "next/navigation";
import { ProjectForm } from "@/components/projects/ProjectForm";
import { ProjectList } from "@/components/projects/ProjectList";
import { Card } from "@/components/ui/Card";
import { getSessionUser } from "@/lib/auth/session";
import { tenantWhere } from "@/lib/db/scope";
import { prisma } from "@/lib/prisma";

export default async function ProjectsPage() {
  const user = await getSessionUser();
  if (!user) redirect("/login?next=/projects");

  const [projects, clients] = await Promise.all([
    prisma.project.findMany({
      where: tenantWhere(user, { archivedAt: null }),
      select: {
        id: true,
        name: true,
        description: true,
        createdAt: true,
        client: { select: { name: true } },
        _count: { select: { tasks: { where: { archivedAt: null, status: { not: "DONE" } } } } },
      },
      orderBy: { createdAt: "desc" },
    }),
    prisma.client.findMany({
      where: tenantWhere(user, {}),
      select: { id: true, name: true },
      orderBy: { name: "asc" },
    }),
  ]);

  const rows = projects.map((project) => ({
    id: project.id,
    name: project.name,
    description: project.description,
    clientName: project.client?.name ?? null,
    openTasks: project._count.tasks,
    createdAt: project.createdAt.toISOString(),
  }));

  return (
    <>
      <h1>Projects</h1>
      <div className="grid">
        <Card title="Active projects">
          <ProjectList projects={rows} />
        </Card>
        <Card title="New project">
          <ProjectForm clients={clients} />
        </Card>
      </div>
    </>
  );
}
