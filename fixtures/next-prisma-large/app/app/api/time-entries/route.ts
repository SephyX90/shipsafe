import { recordActivity } from "@/lib/activity";
import { withAuth } from "@/lib/auth/guards";
import { findProjectForUser } from "@/lib/db/projects";
import { tenantWhere } from "@/lib/db/scope";
import { HttpError, json, parseBody, parseQuery } from "@/lib/http";
import { prisma } from "@/lib/prisma";
import { toSkipTake } from "@/lib/validation/common";
import { timeEntryCreateSchema, timeEntryListSchema, timeEntrySelect } from "@/lib/validation/time";

export const GET = withAuth(async (req, _ctx, user) => {
  const query = parseQuery(req, timeEntryListSchema);

  const where = tenantWhere(user, {
    ...(query.projectId ? { projectId: query.projectId } : {}),
    ...(query.mine === "true" ? { userId: user.id } : {}),
    ...(query.from || query.to
      ? { date: { ...(query.from ? { gte: query.from } : {}), ...(query.to ? { lte: query.to } : {}) } }
      : {}),
  });

  const [entries, total] = await Promise.all([
    prisma.timeEntry.findMany({
      where,
      select: timeEntrySelect,
      orderBy: [{ date: "desc" }, { createdAt: "desc" }],
      ...toSkipTake(query),
    }),
    prisma.timeEntry.count({ where }),
  ]);

  return json({ entries, total, page: query.page, perPage: query.perPage });
});

export const POST = withAuth(async (req, _ctx, user) => {
  const input = await parseBody(req, timeEntryCreateSchema);

  const project = await findProjectForUser(user, input.projectId);
  if (!project || project.archivedAt) throw new HttpError(404, "Project not found");

  const entry = await prisma.timeEntry.create({
    data: {
      orgId: user.orgId,
      projectId: project.id,
      userId: user.id,
      minutes: input.minutes,
      note: input.note ?? null,
      date: input.date,
    },
    select: timeEntrySelect,
  });

  await recordActivity({
    orgId: user.orgId,
    actorId: user.id,
    kind: "time.logged",
    projectId: project.id,
    data: { timeEntryId: entry.id, minutes: entry.minutes },
  });

  return json({ entry }, { status: 201 });
});
