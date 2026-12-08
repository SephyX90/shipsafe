"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { Button } from "@/components/ui/Button";

type ProjectHeaderProps = {
  project: { id: string; name: string; description: string | null; clientName: string | null };
};

export function ProjectHeader({ project }: ProjectHeaderProps) {
  const router = useRouter();
  const [archiving, setArchiving] = useState(false);

  async function archive() {
    if (!window.confirm(`Archive "${project.name}"? Its tasks stay available in the archive.`)) return;
    setArchiving(true);
    const res = await fetch(`/api/projects/${project.id}`, { method: "DELETE" });
    setArchiving(false);
    if (res.ok) {
      router.push("/projects");
      router.refresh();
    }
  }

  return (
    <header className="page-header">
      <div>
        <h1>{project.name}</h1>
        {project.clientName && <p className="muted">{project.clientName}</p>}
        {project.description && <p>{project.description}</p>}
      </div>
      <Button variant="secondary" onClick={archive} disabled={archiving}>
        Archive project
      </Button>
    </header>
  );
}
