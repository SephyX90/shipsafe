import Link from "next/link";

export type ProjectRow = {
  id: string;
  name: string;
  description: string | null;
  clientName: string | null;
  openTasks: number;
  createdAt: string;
};

export function ProjectList({ projects }: { projects: ProjectRow[] }) {
  if (projects.length === 0) {
    return <p className="muted">No projects yet. Create one to start planning work.</p>;
  }

  return (
    <ul className="project-list">
      {projects.map((project) => (
        <li key={project.id} className="project-row">
          <div>
            <Link href={`/projects/${project.id}`} className="project-name">
              {project.name}
            </Link>
            {project.clientName && <span className="muted"> · {project.clientName}</span>}
            {project.description && <p className="muted">{project.description}</p>}
          </div>
          <span className="muted">
            {project.openTasks} {project.openTasks === 1 ? "task" : "tasks"}
          </span>
        </li>
      ))}
    </ul>
  );
}
