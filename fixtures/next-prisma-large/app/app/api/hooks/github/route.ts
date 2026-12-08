import { recordActivity } from "@/lib/activity";
import { errorResponse, json } from "@/lib/http";
import { pushEventSchema, repositoryLink, taskReferences, verifyGithubSignature } from "@/lib/integrations/github";
import { prisma } from "@/lib/prisma";

export async function POST(req: Request) {
  try {
    const secret = process.env.GITHUB_WEBHOOK_SECRET;
    if (!secret) {
      return json({ error: "GitHub integration is not configured" }, { status: 503 });
    }

    const rawBody = await req.text();
    const signature = req.headers.get("x-hub-signature-256");
    if (!verifyGithubSignature(rawBody, signature, secret)) {
      return json({ error: "Invalid signature" }, { status: 401 });
    }

    const event = req.headers.get("x-github-event");
    if (event === "ping") return json({ ok: true });
    if (event !== "push") return json({ ignored: event }, { status: 202 });

    let body: unknown;
    try {
      body = JSON.parse(rawBody);
    } catch {
      return json({ error: "Invalid JSON" }, { status: 400 });
    }
    const parsed = pushEventSchema.safeParse(body);
    if (!parsed.success) return json({ error: "Unexpected payload" }, { status: 400 });

    const { repository, commits } = parsed.data;
    let linked = 0;
    let closed = 0;

    for (const commit of commits) {
      for (const ref of taskReferences(commit.message)) {
        const task = await prisma.task.findFirst({
          where: {
            id: ref.taskId,
            project: { description: { contains: repositoryLink(repository.full_name) } },
          },
          select: {
            id: true,
            status: true,
            project: { select: { id: true, orgId: true, createdById: true } },
          },
        });
        if (!task) continue;

        await recordActivity({
          orgId: task.project.orgId,
          actorId: task.project.createdById,
          kind: "task.updated",
          projectId: task.project.id,
          data: {
            taskId: task.id,
            source: "github",
            repository: repository.full_name,
            commit: commit.id.slice(0, 12),
            message: commit.message.split("\n")[0].slice(0, 200),
            author: commit.author?.name ?? null,
          },
        });
        linked += 1;

        if (ref.closes && task.status !== "DONE") {
          await prisma.task.update({ where: { id: task.id }, data: { status: "DONE" } });
          await recordActivity({
            orgId: task.project.orgId,
            actorId: task.project.createdById,
            kind: "task.completed",
            projectId: task.project.id,
            data: { taskId: task.id, source: "github", commit: commit.id.slice(0, 12) },
          });
          closed += 1;
        }
      }
    }

    return json({ linked, closed });
  } catch (err) {
    return errorResponse(err);
  }
}
