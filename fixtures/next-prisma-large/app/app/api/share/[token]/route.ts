import { findActiveShareLink, loadSharedProject } from "@/lib/db/tasks";
import { errorResponse, json } from "@/lib/http";

type Params = { params: { token: string } };

export async function GET(_req: Request, { params }: Params) {
  try {
    const link = await findActiveShareLink(params.token);
    if (!link) return json({ error: "This link is invalid or has expired" }, { status: 404 });

    const project = await loadSharedProject(link.projectId, link.orgId);
    if (!project) return json({ error: "This link is invalid or has expired" }, { status: 404 });

    return json(
      {
        project: { name: project.name, description: project.description },
        tasks: project.tasks.map((task) => ({
          id: task.id,
          title: task.title,
          status: task.status,
          dueDate: task.dueDate,
          attachments: task.attachments,
        })),
      },
      { headers: { "Cache-Control": "private, no-store" } },
    );
  } catch (err) {
    return errorResponse(err);
  }
}
