import { withAuth } from "@/lib/auth/guards";
import { roleAtLeast } from "@/lib/auth/roles";
import type { SessionUser } from "@/lib/auth/session";
import { findProjectForUser } from "@/lib/db/projects";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { idSchema } from "@/lib/validation/common";
import { timeEntrySelect, timeEntryUpdateSchema } from "@/lib/validation/time";

async function loadEditableEntry(user: SessionUser, rawId: string | undefined) {
  const id = idSchema.safeParse(rawId);
  if (!id.success) throw new HttpError(404, "Not found");

  const entry = await prisma.timeEntry.findFirst({
    where: tenantWhere(user, { id: id.data }),
    select: { id: true, userId: true },
  });
  if (!entry) throw new HttpError(404, "Not found");

  if (entry.userId !== user.id && !roleAtLeast(user.role, "ADMIN")) {
    throw new HttpError(403, "You can only change your own time entries");
  }
  return entry;
}

export const PATCH = withAuth(async (req, ctx, user) => {
  const entry = await loadEditableEntry(user, ctx.params.id);
  const input = await parseBody(req, timeEntryUpdateSchema);

  if (input.projectId) {
    const project = await findProjectForUser(user, input.projectId);
    if (!project || project.archivedAt) throw new HttpError(404, "Project not found");
  }

  const updated = await prisma.timeEntry.update({
    where: { id: entry.id },
    data: {
      ...(input.projectId !== undefined ? { projectId: input.projectId } : {}),
      ...(input.minutes !== undefined ? { minutes: input.minutes } : {}),
      ...(input.note !== undefined ? { note: input.note } : {}),
      ...(input.date !== undefined ? { date: input.date } : {}),
    },
    select: timeEntrySelect,
  });

  return json({ entry: updated });
});

export const DELETE = withAuth(async (_req, ctx, user) => {
  const entry = await loadEditableEntry(user, ctx.params.id);
  await prisma.timeEntry.delete({ where: { id: entry.id } });
  return new Response(null, { status: 204 });
});
